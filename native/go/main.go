// BlindRun binary/archive inspector (Go): magic-byte true type,
// extension disguise, Shannon entropy, and ZIP/JAR/APK contents
// (bundled executables, Zip-Slip traversal). One JSON object out.
// Defensive and read-only; the target is never executed.
package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
)

type Report struct {
	Engine              string  `json:"engine"`
	TrueType            string  `json:"true_type"`
	Extension           string  `json:"extension"`
	Size                int64   `json:"size"`
	Mismatch            bool    `json:"mismatch"`
	PolyglotHint        bool    `json:"polyglot_hint"`
	Entropy             float64 `json:"entropy"`
	HighEntropy         bool    `json:"high_entropy"`
	Archive             bool    `json:"archive"`
	Entries             int     `json:"entries,omitempty"`
	BundledExecutables  int     `json:"bundled_executables,omitempty"`
	TraversalEntries    int     `json:"traversal_entries,omitempty"`
}

func trueType(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return "elf"
	case bytes.HasPrefix(b, []byte("MZ")):
		return "pe-executable"
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		return "zip"
	case bytes.HasPrefix(b, []byte("\x89PNG")):
		return "png"
	case bytes.HasPrefix(b, []byte("\xff\xd8\xff")):
		return "jpeg"
	case bytes.HasPrefix(b, []byte("%PDF")):
		return "pdf"
	case bytes.HasPrefix(b, []byte("#!")):
		return "script"
	default:
		return "unknown"
	}
}

func entropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int64
	for _, c := range data {
		counts[c]++
	}
	e := 0.0
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(data))
			e -= p * math.Log2(p)
		}
	}
	return math.Round(e*1000) / 1000
}

func main() {
	if len(os.Args) < 2 {
		println(`{"error":"usage: blindrun-inspect <file>"}`)
		os.Exit(1)
	}
	path := os.Args[1]
	data, err := os.ReadFile(path)
	if err != nil {
		println(`{"error":"cannot open"}`)
		os.Exit(1)
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	tt := trueType(data)
	r := Report{Engine: "go", TrueType: tt, Extension: ext, Size: int64(len(data)),
		Entropy: entropy(data)}
	r.HighEntropy = r.Entropy > 7.2
	r.Mismatch = (tt == "pe-executable" && ext != "exe" && ext != "dll") ||
		(tt == "elf" && (ext == "jpg" || ext == "png" || ext == "txt" || ext == "pdf")) ||
		(tt == "script" && (ext == "jpg" || ext == "png" || ext == "exe"))
	head := data
	if len(head) > 1<<20 {
		head = head[:1<<20]
	}
	r.PolyglotHint = (tt != "zip" && bytes.Contains(head, []byte("PK\x03\x04"))) ||
		(tt != "elf" && len(head) > 4 && bytes.Contains(head[4:], []byte("\x7fELF")))
	if zr, err := zip.OpenReader(path); err == nil {
		defer zr.Close()
		r.Archive = true
		for _, f := range zr.File {
			r.Entries++
			n := strings.ToLower(f.Name)
			if strings.HasSuffix(n, ".exe") || strings.HasSuffix(n, ".dll") ||
				strings.HasSuffix(n, ".sh") || strings.HasSuffix(n, ".ps1") ||
				strings.HasSuffix(n, ".bat") {
				r.BundledExecutables++
			}
			if strings.Contains(n, "../") || strings.HasPrefix(n, "/") {
				r.TraversalEntries++
			}
		}
	}
	out, _ := json.Marshal(r)
	println(string(out))
}
