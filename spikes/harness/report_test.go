package harness

import (
	"bytes"
	"testing"
)

func TestWriteTable(t *testing.T) {
	RegisterSecret("tbl-secret-value")
	var buf bytes.Buffer
	WriteTable(&buf, []Result{
		{Case: "put", Target: "garage", Outcome: "ok"},
		{Case: "put", Target: "seaweedfs", Outcome: "ok"},
		{Case: "range|odd", Target: "garage", Outcome: "206", Detail: "line one\nline two with tbl-secret-value"},
		{Case: "multi", Target: "seaweedfs", Outcome: ""},
	})
	const want = "| Case | garage | seaweedfs |\n" +
		"| --- | --- | --- |\n" +
		"| put | ok | ok |\n" +
		"| range\\|odd | 206 | not run |\n" +
		"| multi | not run | not run |\n" +
		"\nDetails:\n" +
		"- range\\|odd / garage: line one line two with [redacted]\n"
	if got := buf.String(); got != want {
		t.Errorf("table mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}
