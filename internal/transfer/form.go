package transfer

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
)

var (
	// ErrFormFieldAfterFile means a non-file part followed the file part.
	ErrFormFieldAfterFile = errors.New("form field after the file part")
	// ErrMultipleFiles means a second file part followed the file part.
	ErrMultipleFiles = errors.New("more than one file part")
	// ErrFormFieldsTooLarge means the field values before the file part
	// exceeded FormFieldLimit.
	ErrFormFieldsTooLarge = errors.New("form fields too large")
	// ErrFormInvalid means the form is malformed: not multipart/form-data, no
	// file part, or a repeated visibility or classification field.
	ErrFormInvalid = errors.New("invalid upload form")
)

// FormFieldLimit caps the bytes of the field values (not headers or names)
// that come before the file part.
const FormFieldLimit = 64 << 10

// Form is an upload form read up to the start of its file part. File streams
// the part body; its final read returns io.EOF when the form ended cleanly,
// or ErrFormFieldAfterFile or ErrMultipleFiles when another part follows.
type Form struct {
	Visibility, Classification       string
	VisibilitySet, ClassificationSet bool
	Filename, ContentType            string // base name; part type or application/octet-stream
	File                             io.Reader
}

// OpenForm reads the parts of a multipart/form-data body up to the part named
// file. Every other part before it is a field: visibility and classification
// are kept, any other is ignored, and all count towards FormFieldLimit.
func OpenForm(body io.Reader, contentType string) (*Form, error) {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		return nil, ErrFormInvalid
	}
	eb := &eofBody{r: body}
	mr := multipart.NewReader(eb, params["boundary"])
	f := &Form{}
	used := 0
	for {
		p, err := mr.NextPart()
		if err != nil {
			if g := eb.bodyErr(err); g != nil {
				return nil, g
			}
			return nil, ErrFormInvalid // no file part, or a malformed form
		}
		name := p.FormName()
		if name == "file" {
			f.Filename = p.FileName()
			f.ContentType = p.Header.Get("Content-Type")
			if f.ContentType == "" {
				f.ContentType = "application/octet-stream"
			}
			f.File = &formFile{mr: mr, part: p, eb: eb}
			return f, nil
		}
		var val bytes.Buffer
		_, err = io.Copy(&val, io.LimitReader(p, int64(FormFieldLimit-used)+1))
		if err != nil {
			if g := eb.bodyErr(err); g != nil {
				return nil, g
			}
			return nil, ErrFormInvalid
		}
		if used+val.Len() > FormFieldLimit {
			return nil, ErrFormFieldsTooLarge
		}
		used += val.Len()
		switch name {
		case "visibility":
			if f.VisibilitySet {
				return nil, ErrFormInvalid
			}
			f.Visibility, f.VisibilitySet = val.String(), true
		case "classification":
			if f.ClassificationSet {
				return nil, ErrFormInvalid
			}
			f.Classification, f.ClassificationSet = val.String(), true
		}
	}
}

// bodyErr maps a read error that comes from the client's connection to its
// sentinel, or nil when err is not one.
func bodyErr(err error) error {
	switch {
	case errors.Is(err, ErrClientTimeout), errors.Is(err, ErrClientGone):
		return err
	case isTimeout(err):
		return ErrClientTimeout
	case IsGone(err):
		return ErrClientGone
	}
	return nil
}

// eofBody remembers whether the request body itself returned a clean io.EOF.
// A form that ends there without its closing boundary is malformed, not a
// client that went away: net/http gives io.ErrUnexpectedEOF for a body that
// stops short of its Content-Length.
type eofBody struct {
	r   io.Reader
	eof bool
}

func (b *eofBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF { //nolint:errorlint // only the body's own bare io.EOF is a clean end
		b.eof = true
	}
	return n, err
}

// bodyErr is bodyErr, except that a truncation after a clean end of the body
// is a malformed form.
func (b *eofBody) bodyErr(err error) error {
	if b.eof && errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrFormInvalid
	}
	return bodyErr(err)
}

// formFile reads the file part and, at its end, looks at what follows.
type formFile struct {
	mr   *multipart.Reader
	part *multipart.Part
	eb   *eofBody
	err  error // sticky final error
}

func (f *formFile) Read(b []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	n, err := f.part.Read(b)
	if err == nil {
		return n, nil
	}
	if !errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		if f.eb.eof && errors.Is(err, io.ErrUnexpectedEOF) {
			err = ErrFormInvalid
		}
		f.err = err
		return n, err
	}
	f.err = f.after()
	if n > 0 {
		return n, nil // the sentinel comes with the next read
	}
	return 0, f.err
}

// after classifies what follows the file part.
func (f *formFile) after() error {
	next, err := f.mr.NextPart()
	if err == nil {
		if next.FormName() == "file" || next.FileName() != "" {
			return ErrMultipleFiles
		}
		return ErrFormFieldAfterFile
	}
	if err == io.EOF { //nolint:errorlint // NextPart's bare io.EOF is the clean end; a wrapped one is truncation
		return io.EOF
	}
	if g := f.eb.bodyErr(err); g != nil {
		return g
	}
	if errors.Is(err, io.EOF) {
		if f.eb.eof {
			return ErrFormInvalid // the body ended cleanly without its closing boundary
		}
		return io.ErrUnexpectedEOF // the closing boundary never came
	}
	return ErrBodyBroken
}
