package httpproxy

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// event is one server-sent event.
type event struct {
	ID    string
	Event string
	Data  string
}

var errEventTooLarge = errors.New("sse event too large")

// readEvent reads the next event, bounding its size.
func readEvent(br *bufio.Reader, max int64) (*event, error) {
	ev := &event{}
	var data strings.Builder
	hasData := false
	var size int64
	for {
		line, err := br.ReadString('\n')
		size += int64(len(line))
		if size > max {
			return nil, errEventTooLarge
		}
		if err != nil {
			if errors.Is(err, io.EOF) && (hasData || line != "") {
				if line != "" {
					parseField(ev, &data, &hasData, strings.TrimRight(line, "\r\n"))
				}
				if hasData {
					ev.Data = data.String()
					return ev, nil
				}
			}
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if hasData {
				ev.Data = data.String()
				return ev, nil
			}
			// keep-alive or id-only event: skip
			ev = &event{}
			continue
		}
		parseField(ev, &data, &hasData, line)
	}
}

func parseField(ev *event, data *strings.Builder, hasData *bool, line string) {
	if strings.HasPrefix(line, ":") {
		return
	}
	field, value, _ := strings.Cut(line, ":")
	value = strings.TrimPrefix(value, " ")
	switch field {
	case "data":
		if *hasData {
			data.WriteByte('\n')
		}
		data.WriteString(value)
		*hasData = true
	case "id":
		if safeHeaderValue(value) {
			ev.ID = value
		}
	case "event":
		ev.Event = value
	}
}

// safeHeaderValue accepts short visible-ASCII values only.
func safeHeaderValue(v string) bool {
	if len(v) == 0 || len(v) > 256 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}
