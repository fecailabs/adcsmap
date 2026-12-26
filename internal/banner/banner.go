package banner

import (
	"fmt"
	"io"
	"strings"
)

const (
	Name    = "adcsmap"
	Version = "0.1.0"
	Tagline = "ADCS certificate template enumerator"
	Org     = "FecaiLabs"
	Notice  = "authorised PKI assessments only"
)

var letterBlocks = map[rune][5]string{
	'a': {
		"  __ _ ",
		" / _` |",
		"| (_| |",
		" \\__,_|",
		"       ",
	},
	'd': {
		" _     ",
		"| |    ",
		"| |__  ",
		"|_.__/ ",
		"       ",
	},
	'c': {
		"  ___ ",
		" / __|",
		"| (__ ",
		" \\___|",
		"      ",
	},
	's': {
		" ___ ",
		"/ __|",
		"\\__ \\",
		"|___/",
		"     ",
	},
	'm': {
		" __  __ ",
		"|  \\/  |",
		"| |\\/| |",
		"|_|  |_|",
		"        ",
	},
	'p': {
		" _ __  ",
		"| '_ \\ ",
		"| |_) |",
		"| .__/ ",
		"|_|    ",
	},
}

func Art() []string {
	word := []rune(Name)
	rows := make([]string, 5)
	for _, r := range word {
		block, ok := letterBlocks[r]
		if !ok {
			continue
		}
		for i := 0; i < 5; i++ {
			rows[i] += block[i]
		}
	}
	return rows
}

func Header() string {
	return fmt.Sprintf("%s %s - %s", Name, Version, Tagline)
}

func Footer() string {
	return fmt.Sprintf("%s - %s", Org, Notice)
}

func Print(w io.Writer, color bool) error {
	var sb strings.Builder
	for _, line := range Art() {
		sb.WriteString(line)
		sb.WriteString("\n")
	}
	sb.WriteString(Header())
	sb.WriteString("\n")
	sb.WriteString(Footer())
	sb.WriteString("\n")
	text := sb.String()
	if color {
		if _, err := fmt.Fprintf(w, "\x1b[35m%s\x1b[0m", text); err != nil {
			return err
		}
		return nil
	}
	_, err := fmt.Fprint(w, text)
	return err
}
