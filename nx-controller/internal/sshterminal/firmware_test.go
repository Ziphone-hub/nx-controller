package sshterminal

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestFirmwareCommandsUseFixedWrapperAndCanonicalArguments(t *testing.T) {
	id := strings.Repeat("a", 32)
	sha := strings.Repeat("b", 64)
	testImage := strings.NewReader("fixture")
	for _, test := range []struct {
		request FirmwareCommand
		want    string
	}{
		{FirmwareCommand{Action: "stage", SHA256: sha, Mode: "keep", Image: testImage}, firmwareWrapper + " stage " + sha + " keep"},
		{FirmwareCommand{Action: "apply", ID: id, SHA256: sha, Mode: "clean"}, firmwareWrapper + " apply " + id + " " + sha + " clean confirm-clean"},
		{FirmwareCommand{Action: "discard", ID: id}, firmwareWrapper + " discard " + id},
		{FirmwareCommand{Action: "discard", ID: id[:31] + ";"}, ""},
		{FirmwareCommand{Action: "apply", ID: id, SHA256: strings.ToUpper(sha), Mode: "clean"}, ""},
		{FirmwareCommand{Action: "apply", ID: id, SHA256: sha, Mode: "clean confirm-clean"}, ""},
		{FirmwareCommand{Action: "show"}, ""},
	} {
		command, ok := test.request.command()
		if command != test.want || ok != (test.want != "") {
			t.Fatalf("%s produced invalid fixed-wrapper command", test.request.Action)
		}
	}
}

func TestFirmwareApplyRequiresACompleteAcceptedReceipt(t *testing.T) {
	var out firmwareResponse
	receipt := `{"id":"c","sha256":"d","mode":"keep","size":4096,"status":"accepted"}`
	_, _ = out.Write([]byte(receipt))
	if _, err := out.reply("apply", io.ErrUnexpectedEOF); !errors.Is(err, ErrFirmwareUncertain) {
		t.Fatal("partial line was accepted before SSH disconnected")
	}
	_, _ = out.Write([]byte("\n"))
	if reply, err := out.reply("apply", io.ErrUnexpectedEOF); err != nil || reply.Status != "accepted" {
		t.Fatalf("complete receipt lost after expected disconnect: %+v, %v", reply, err)
	}
}

type firmwareExitStatus int

func (firmwareExitStatus) Error() string     { return "fixture remote exit" }
func (e firmwareExitStatus) ExitStatus() int { return int(e) }

func TestMissingFirmwareWrapperIsKnownOnlyBeforeStaging(t *testing.T) {
	var out firmwareResponse
	if _, err := out.reply("stage", firmwareExitStatus(127)); !errors.Is(err, ErrFirmwareUnsupported) {
		t.Fatal("old firmware without the wrapper was not distinguished")
	}
	if _, err := out.reply("apply", firmwareExitStatus(127)); !errors.Is(err, ErrFirmwareUncertain) {
		t.Fatal("missing apply receipt was allowed to release the operation")
	}
}
