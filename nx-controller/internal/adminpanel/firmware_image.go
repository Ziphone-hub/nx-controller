package adminpanel

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"slices"
)

const (
	firmwareMinSize = 4096
	firmwareMaxSize = 32 * 1024 * 1024
)

var errFirmwareModel = errors.New("image is not a Netis NX31 OpenWrt sysupgrade")

// Verify the FIT header and OpenWrt fwtool metadata, checking the fwtool
// CRC and exact target. The router still checks its live board and sysupgrade.
func validateNetisImage(image io.ReaderAt, size int64) error {
	if size < firmwareMinSize || size > firmwareMaxSize {
		return errFirmwareModel
	}
	var header [40]byte
	if _, err := image.ReadAt(header[:], 0); err != nil {
		return errFirmwareModel
	}
	fitSize := int64(binary.BigEndian.Uint32(header[4:8]))
	if binary.BigEndian.Uint32(header[:4]) != 0xd00dfeed || fitSize < int64(len(header)) || fitSize >= size {
		return errFirmwareModel
	}
	end := size
	for range 2 {
		const trailerSize = 16
		if end < fitSize+trailerSize {
			return errFirmwareModel
		}
		var trailer [trailerSize]byte
		if _, err := image.ReadAt(trailer[:], end-trailerSize); err != nil || string(trailer[:4]) != "FWx0" ||
			trailer[9] != 0 || trailer[10] != 0 || trailer[11] != 0 {
			return errFirmwareModel
		}
		chunkSize := int64(binary.BigEndian.Uint32(trailer[12:]))
		start := end - chunkSize
		if chunkSize <= trailerSize || start < fitSize {
			return errFirmwareModel
		}
		switch trailer[8] {
		case 0: // optional detached signature appended after the metadata
			if end != size || chunkSize > 1024+trailerSize || !verifyFwtoolCRC(image, end-trailerSize, trailer[4:8]) {
				return errFirmwareModel
			}
			end = start
		case 1:
			const metadataHeaderSize = 8
			metadataSize := chunkSize - trailerSize - metadataHeaderSize
			if metadataSize < 2 || metadataSize > 30*1024 || !verifyFwtoolCRC(image, end-trailerSize, trailer[4:8]) {
				return errFirmwareModel
			}
			buf := make([]byte, metadataHeaderSize+metadataSize)
			if _, err := image.ReadAt(buf, start); err != nil || !bytes.Equal(buf[:metadataHeaderSize], make([]byte, metadataHeaderSize)) {
				return errFirmwareModel
			}
			var metadata struct {
				Supported []string `json:"supported_devices"`
				Version   struct {
					Target string `json:"target"`
					Board  string `json:"board"`
				} `json:"version"`
			}
			if json.Unmarshal(buf[metadataHeaderSize:], &metadata) != nil ||
				!slices.Contains(metadata.Supported, "netis,nx31") || metadata.Version.Target != "mediatek/filogic" ||
				metadata.Version.Board != "netis_nx31" {
				return errFirmwareModel
			}
			return nil
		default:
			return errFirmwareModel
		}
	}
	return errFirmwareModel
}

func verifyFwtoolCRC(image io.ReaderAt, end int64, expected []byte) bool {
	crc := crc32.NewIEEE()
	sized, err := io.Copy(crc, io.NewSectionReader(image, 0, end))
	// fwtool writes the internal IEEE CRC state before the final complement.
	return err == nil && sized == end && ^crc.Sum32() == binary.BigEndian.Uint32(expected)
}
