package banner

import (
	"bytes"
	"strings"
	"testing"
)

func TestArtHasSevenLettersInFiveRows(t *testing.T) {
	rows := Art()
	if len(rows) != 5 {
		t.Fatalf("rows = %d, want 5", len(rows))
	}
	width := len(rows[0])
	for i, row := range rows {
		if len(row) != width {
			t.Errorf("row %d width = %d, want %d", i, len(row), width)
		}
	}
	if !strings.Contains(rows[0], "___") {
		t.Errorf("row 0 missing letter shapes: %q", rows[0])
	}
}

func TestHeaderAndFooterText(t *testing.T) {
	if Header() != "adcsmap 0.1.0 - ADCS certificate template enumerator" {
		t.Errorf("header = %q", Header())
	}
	if Footer() != "FecaiLabs - authorised PKI assessments only" {
		t.Errorf("footer = %q", Footer())
	}
}

func TestPrintPlainAndColor(t *testing.T) {
	var plain bytes.Buffer
	if err := Print(&plain, false); err != nil {
		t.Fatalf("Print: %v", err)
	}
	out := plain.String()
	if !strings.Contains(out, Header()) || !strings.Contains(out, Footer()) {
		t.Errorf("plain banner missing header or footer: %q", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("plain banner contains escape codes")
	}
	var colored bytes.Buffer
	if err := Print(&colored, true); err != nil {
		t.Fatalf("Print: %v", err)
	}
	if !strings.HasPrefix(colored.String(), "\x1b[35m") || !strings.HasSuffix(colored.String(), "\x1b[0m") {
		t.Errorf("colored banner missing escape wrapper")
	}
}
