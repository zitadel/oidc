package http

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
)

func MarshalJSON(w http.ResponseWriter, i any) {
	MarshalJSONWithStatus(w, i, http.StatusOK)
}

func MarshalJSONWithStatus(w http.ResponseWriter, i any, status int) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	if i == nil || (reflect.ValueOf(i).Kind() == reflect.Ptr && reflect.ValueOf(i).IsNil()) {
		return
	}
	err := json.NewEncoder(w).Encode(i)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func ConcatenateJSON(first, second []byte) ([]byte, error) {
	// JSON produced by an encoder or written by hand commonly carries
	// surrounding whitespace, such as the newline json.Encoder appends.
	first = bytes.TrimSpace(first)
	second = bytes.TrimSpace(second)
	if len(first) < 2 || first[0] != '{' || first[len(first)-1] != '}' {
		return nil, fmt.Errorf("jws: invalid JSON %s", first)
	}
	if len(second) < 2 || second[0] != '{' || second[len(second)-1] != '}' {
		return nil, fmt.Errorf("jws: invalid JSON %s", second)
	}
	// check empty
	if len(bytes.TrimSpace(first[1:len(first)-1])) == 0 {
		return bytes.Clone(second), nil
	}
	if len(bytes.TrimSpace(second[1:len(second)-1])) == 0 {
		return bytes.Clone(first), nil
	}

	// Do not mutate the caller's slices.
	merged := make([]byte, 0, len(first)+len(second)-1)
	merged = append(merged, first[:len(first)-1]...)
	merged = append(merged, ',')
	merged = append(merged, second[1:]...)
	return merged, nil
}
