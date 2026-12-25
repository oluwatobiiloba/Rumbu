package backend

import (
	"reflect"
	"testing"

	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

// TestKeyTypeRequired: an object is named to a store by a key.Key and by
// nothing else, and only package key can make one that is not empty. The
// string parameters that exist are upload IDs, which a store refuses for any
// other key.
func TestKeyTypeRequired(t *testing.T) {
	keyType, text := reflect.TypeFor[key.Key](), reflect.TypeFor[string]()
	noKey := map[string]bool{"CheckBucket": true, "List": true, "ListMultipartUploads": true, "Capabilities": true}
	uploadID := map[string]bool{"UploadPart": true, "CompleteMultipart": true, "AbortMultipart": true, "ListParts": true, "PresignPart": true}
	b := reflect.TypeFor[Backend]()
	for i := range b.NumMethod() {
		m := b.Method(i)
		keys, texts := 0, 0
		for j := range m.Type.NumIn() {
			switch m.Type.In(j) {
			case keyType:
				keys++
			case text:
				texts++
			}
		}
		if (keys == 0) != noKey[m.Name] {
			t.Errorf("%s takes %d keys", m.Name, keys)
		}
		if (texts == 1) != uploadID[m.Name] || texts > 1 {
			t.Errorf("%s takes %d strings", m.Name, texts)
		}
	}
	if f, ok := reflect.TypeFor[ListOptions]().FieldByName("Prefix"); !ok || f.Type != reflect.TypeFor[key.Prefix]() {
		t.Error("a listing takes a prefix that is not a key.Prefix")
	}
	for _, typ := range []reflect.Type{keyType, reflect.TypeFor[key.Prefix]()} {
		if typ.Kind() != reflect.Struct {
			t.Fatalf("%s is a %s, so any text converts to it", typ, typ.Kind())
		}
		for i := range typ.NumField() {
			if f := typ.Field(i); f.IsExported() {
				t.Errorf("%s.%s can be set from outside", typ, f.Name)
			}
		}
	}
}
