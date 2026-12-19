package autowire

import (
	"strings"
	"testing"
)

func TestUpsertBlockReplacesCollapsesAndPreservesCRLF(t *testing.T) {
	data := "line1\r\n" +
		"# >>> kfuse >>>\r\n" +
		"export OLD=1\r\n" +
		"# <<< kfuse <<<\r\n" +
		"line2\r\n" +
		"# >>> kfuse >>>\r\n" +
		"old2\r\n" +
		"# <<< kfuse <<<\r\n" +
		"end\r\n"
	want := "line1\r\n" +
		"# >>> kfuse >>>\r\n" +
		"new1\r\n" +
		"new2\r\n" +
		"# <<< kfuse <<<\r\n" +
		"line2\r\n" +
		"end\r\n"

	updated, err := upsertBlock([]byte(data), []string{"new1", "new2"})
	if err != nil {
		t.Fatal(err)
	}
	if string(updated) != want {
		t.Fatalf("upsertBlock:\nwant %q\ngot  %q", want, updated)
	}
	again, err := upsertBlock(updated, []string{"new1", "new2"})
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != want {
		t.Fatalf("idempotent upsertBlock changed bytes:\n%q", again)
	}

	removed, changed, err := removeBlocks(updated)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("removeBlocks reported no change")
	}
	wantRemoved := "line1\r\nline2\r\nend\r\n"
	if string(removed) != wantRemoved {
		t.Fatalf("removeBlocks = %q, want %q", removed, wantRemoved)
	}
	againRemoved, changed, err := removeBlocks(removed)
	if err != nil {
		t.Fatal(err)
	}
	if changed || string(againRemoved) != wantRemoved {
		t.Fatalf("second removeBlocks = (%q, %v), want unchanged", againRemoved, changed)
	}
}

func TestUpsertBlockAppendsNewlineWhenMissing(t *testing.T) {
	updated, err := upsertBlock([]byte("export A=1"), []string{"export B=2"})
	if err != nil {
		t.Fatal(err)
	}
	want := "export A=1\n# >>> kfuse >>>\nexport B=2\n# <<< kfuse <<<\n"
	if string(updated) != want {
		t.Fatalf("upsertBlock = %q, want %q", updated, want)
	}
	if strings.Count(string(updated), blockStartMarker) != 1 || strings.Count(string(updated), blockEndMarker) != 1 {
		t.Fatalf("markers not written once:\n%s", updated)
	}
	removed, changed, err := removeBlocks(updated)
	if err != nil || !changed {
		t.Fatalf("removeBlocks = (%q, %v, %v)", removed, changed, err)
	}
	if got := string(removed); got != "export A=1\n" {
		t.Fatalf("removed block content = %q", got)
	}
}

func TestBlockMarkerErrorsLeaveDataUnchanged(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{"unterminated", "# >>> kfuse >>>\nexport A=1\n"},
		{"nested start", "# >>> kfuse >>>\n# >>> kfuse >>>\n# <<< kfuse <<<\n"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := upsertBlock([]byte(test.data), []string{"x"}); err == nil {
				t.Fatal("upsertBlock succeeded, want error")
			}
			got, changed, err := removeBlocks([]byte(test.data))
			if err == nil {
				t.Fatal("removeBlocks succeeded, want error")
			}
			if changed || string(got) != test.data {
				t.Fatalf("removeBlocks changed malformed data: %q", got)
			}
		})
	}
}

func TestRemoveBlocksWithoutBlockIsNoop(t *testing.T) {
	data := []byte("export KEEP=1\n")
	got, changed, err := removeBlocks(data)
	if err != nil {
		t.Fatal(err)
	}
	if changed || string(got) != string(data) {
		t.Fatalf("removeBlocks no-op failed: %q, %v", got, changed)
	}
}
