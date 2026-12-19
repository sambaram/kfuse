package autowire

import (
	"bytes"
	"fmt"
	"strings"
)

const (
	blockStartMarker = "# >>> kfuse >>>"
	blockEndMarker   = "# <<< kfuse <<<"
)

type textLine struct {
	text   string
	ending string
}

func splitTextLines(data []byte) []textLine {
	s := string(data)
	lines := make([]textLine, 0, strings.Count(s, "\n")+1)
	for len(s) > 0 {
		idx := strings.IndexByte(s, '\n')
		if idx < 0 {
			lines = append(lines, textLine{text: s})
			break
		}
		raw := s[:idx]
		ending := "\n"
		if strings.HasSuffix(raw, "\r") {
			raw = raw[:len(raw)-1]
			ending = "\r\n"
		}
		lines = append(lines, textLine{text: raw, ending: ending})
		s = s[idx+1:]
	}
	return lines
}

func detectLineEnding(data []byte) string {
	if bytes.Contains(data, []byte("\r\n")) {
		return "\r\n"
	}
	return "\n"
}

func writeTextLine(buf *bytes.Buffer, line textLine) {
	buf.WriteString(line.text)
	buf.WriteString(line.ending)
}

func renderBlockLines(contents []string, ending string) []textLine {
	if ending == "" {
		ending = "\n"
	}
	lines := make([]textLine, 0, len(contents)+2)
	lines = append(lines, textLine{text: blockStartMarker, ending: ending})
	for _, content := range contents {
		lines = append(lines, textLine{text: content, ending: ending})
	}
	lines = append(lines, textLine{text: blockEndMarker, ending: ending})
	return lines
}

func findBlocks(lines []textLine) ([][2]int, error) {
	var blocks [][2]int
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i].text) != blockStartMarker {
			continue
		}
		end := -1
		for j := i + 1; j < len(lines); j++ {
			trimmed := strings.TrimSpace(lines[j].text)
			if trimmed == blockStartMarker {
				return nil, fmt.Errorf("nested kfuse block marker at line %d", j+1)
			}
			if trimmed == blockEndMarker {
				end = j
				break
			}
		}
		if end < 0 {
			return nil, fmt.Errorf("unterminated kfuse block starting at line %d", i+1)
		}
		blocks = append(blocks, [2]int{i, end})
		i = end
	}
	return blocks, nil
}

func blockContentMatches(lines []textLine, span [2]int, contents []string) bool {
	if span[1]-span[0]-1 != len(contents) {
		return false
	}
	for i, content := range contents {
		if lines[span[0]+1+i].text != content {
			return false
		}
	}
	return true
}

func upsertBlock(data []byte, contents []string) ([]byte, error) {
	lines := splitTextLines(data)
	blocks, err := findBlocks(lines)
	if err != nil {
		return nil, err
	}
	ending := detectLineEnding(data)
	blockLines := renderBlockLines(contents, ending)

	if len(blocks) == 0 {
		var buf bytes.Buffer
		buf.Write(data)
		if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
			buf.WriteString(ending)
		}
		for _, line := range blockLines {
			writeTextLine(&buf, line)
		}
		return buf.Bytes(), nil
	}

	if len(blocks) == 1 && blockContentMatches(lines, blocks[0], contents) {
		return data, nil
	}

	skip := make([]bool, len(lines))
	for _, span := range blocks {
		for i := span[0]; i <= span[1]; i++ {
			skip[i] = true
		}
	}
	firstStart := blocks[0][0]
	var buf bytes.Buffer
	for i, line := range lines {
		if i == firstStart {
			for _, blockLine := range blockLines {
				writeTextLine(&buf, blockLine)
			}
			continue
		}
		if skip[i] {
			continue
		}
		writeTextLine(&buf, line)
	}
	return buf.Bytes(), nil
}

func removeBlocks(data []byte) ([]byte, bool, error) {
	lines := splitTextLines(data)
	blocks, err := findBlocks(lines)
	if err != nil {
		return data, false, err
	}
	if len(blocks) == 0 {
		return data, false, nil
	}
	skip := make([]bool, len(lines))
	for _, span := range blocks {
		for i := span[0]; i <= span[1]; i++ {
			skip[i] = true
		}
	}
	var buf bytes.Buffer
	for i, line := range lines {
		if skip[i] {
			continue
		}
		writeTextLine(&buf, line)
	}
	return buf.Bytes(), true, nil
}
