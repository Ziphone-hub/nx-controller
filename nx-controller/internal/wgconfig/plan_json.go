package wgconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ReadPlan decodes and validates a single, bounded JSON plan.
func ReadPlan(reader io.Reader) (Plan, error) {
	const maxPlanSize = 128 * 1024
	var plan Plan
	data, err := io.ReadAll(io.LimitReader(reader, maxPlanSize+1))
	if err != nil {
		return plan, err
	}
	if len(data) > maxPlanSize {
		return plan, errors.New("WireGuard plan is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&plan); err != nil {
		return plan, fmt.Errorf("decode WireGuard plan: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return plan, errors.New("WireGuard plan contains trailing data")
	}
	return plan, plan.Validate()
}
