// Package jsonrpc holds the minimal JSON-RPC 2.0 message model Gunter needs
// to proxy MCP traffic. Messages are kept as raw JSON where possible so that
// fields Gunter does not understand are forwarded unchanged.
package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Standard and Gunter-specific error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	// CodeBlocked is returned when Gunter blocks a request by policy.
	CodeBlocked = -32001
)

// Message is a single JSON-RPC 2.0 message: request, notification, or response.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Error is a JSON-RPC error object.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Kind classifies a message.
type Kind int

const (
	KindInvalid Kind = iota
	KindRequest
	KindNotification
	KindResponse
)

func (k Kind) String() string {
	switch k {
	case KindRequest:
		return "request"
	case KindNotification:
		return "notification"
	case KindResponse:
		return "response"
	}
	return "invalid"
}

// Kind returns the kind of the message.
func (m *Message) Kind() Kind {
	hasID := len(m.ID) > 0 && !bytes.Equal(m.ID, []byte("null"))
	switch {
	case m.Method != "" && hasID:
		return KindRequest
	case m.Method != "":
		return KindNotification
	case len(m.ID) > 0 && (m.Result != nil || m.Error != nil):
		return KindResponse
	}
	return KindInvalid
}

// IDKey returns a canonical string for the message ID, usable as a map key.
func (m *Message) IDKey() string { return IDKey(m.ID) }

// IDKey canonicalises a raw JSON-RPC id.
func IDKey(id json.RawMessage) string {
	var v any
	dec := json.NewDecoder(bytes.NewReader(id))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return string(id)
	}
	switch t := v.(type) {
	case string:
		return "s:" + t
	case json.Number:
		return "n:" + t.String()
	}
	return string(id)
}

// ErrBatch is returned by Parse for JSON-RPC batches, which Gunter rejects.
var ErrBatch = errors.New("json-rpc batches are not supported")

// Parse decodes a single JSON-RPC message.
func Parse(b []byte) (*Message, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, errors.New("empty message")
	}
	if b[0] == '[' {
		return nil, ErrBatch
	}
	var m Message
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("invalid json-rpc message: %w", err)
	}
	if m.JSONRPC != "2.0" {
		return nil, errors.New("invalid json-rpc version")
	}
	if m.Kind() == KindInvalid {
		return nil, errors.New("invalid json-rpc message shape")
	}
	return &m, nil
}

// Marshal encodes a message without HTML escaping.
func Marshal(m *Message) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// NewError builds an error response for the given id.
func NewError(id json.RawMessage, code int, msg string) *Message {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &Message{JSONRPC: "2.0", ID: id, Error: &Error{Code: code, Message: msg}}
}

// NewResult builds a success response for the given id.
func NewResult(id json.RawMessage, result any) (*Message, error) {
	b, err := MarshalValue(result)
	if err != nil {
		return nil, err
	}
	return &Message{JSONRPC: "2.0", ID: id, Result: b}, nil
}

// NewRequest builds a request.
func NewRequest(id json.RawMessage, method string, params any) (*Message, error) {
	m := &Message{JSONRPC: "2.0", ID: id, Method: method}
	if params != nil {
		b, err := MarshalValue(params)
		if err != nil {
			return nil, err
		}
		m.Params = b
	}
	return m, nil
}

// NewNotification builds a notification.
func NewNotification(method string, params any) (*Message, error) {
	m := &Message{JSONRPC: "2.0", Method: method}
	if params != nil {
		b, err := MarshalValue(params)
		if err != nil {
			return nil, err
		}
		m.Params = b
	}
	return m, nil
}

// MarshalValue encodes any value as JSON without HTML escaping.
func MarshalValue(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n")), nil
}

// Decode unmarshals raw JSON preserving numbers as json.Number.
func Decode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(v)
}
