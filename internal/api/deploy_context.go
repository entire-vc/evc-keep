package api

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// deployContext is client-asserted correlation metadata, never authority.
// Its zero value means the optional context object was absent.
type deployContext struct{ SessionRef string }

func (c *deployContext) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	var ref string
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 1 ||
		json.Unmarshal(fields["session_ref"], &ref) != nil ||
		utf8.RuneCountInString(ref) < 1 || utf8.RuneCountInString(ref) > 128 || strings.ContainsRune(ref, 0) {
		return errors.New("invalid deployment context")
	}
	c.SessionRef = ref
	return nil
}
