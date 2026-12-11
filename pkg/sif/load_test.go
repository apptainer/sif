// Copyright (c) Contributors to the Apptainer project, established as
//   Apptainer a Series of LF Projects LLC.
//   For website terms of use, trademark policy, privacy policy and other
//   project policies see https://lfprojects.org/policies
// Copyright (c) 2018-2021, Sylabs Inc. All rights reserved.
// This software is licensed under a 3-clause BSD license. Please consult the
// LICENSE file distributed with the sources of this project regarding your
// rights to use or distribute this software.

package sif

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadContainerFromPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		opts []LoadOpt
	}{
		{
			name: "NoOpts",
			path: filepath.Join(corpus, "one-group.sif"),
		},
		{
			name: "ReadOnly",
			path: filepath.Join(corpus, "one-group.sif"),
			opts: []LoadOpt{OptLoadWithFlag(os.O_RDONLY)},
		},
		{
			name: "ReadWrite",
			path: filepath.Join(corpus, "one-group.sif"),
			opts: []LoadOpt{OptLoadWithFlag(os.O_RDWR)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := LoadContainerFromPath(tt.path, tt.opts...)
			if err != nil {
				t.Fatalf("failed to load container: %v", err)
			}

			if err := f.UnloadContainer(); err != nil {
				t.Errorf("failed to unload container: %v", err)
			}
		})
	}
}

func TestLoadContainer(t *testing.T) {
	tests := []struct {
		name string
		opts []LoadOpt
	}{
		{
			name: "NoOpts",
		},
		{
			name: "CloseOnUnload",
			opts: []LoadOpt{OptLoadWithCloseOnUnload(true)},
		},
		{
			name: "NoCloseOnUnload",
			opts: []LoadOpt{OptLoadWithCloseOnUnload(false)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rw, err := os.Open(filepath.Join(corpus, "one-group.sif"))
			if err != nil {
				t.Fatal(err)
			}
			defer rw.Close()

			f, err := LoadContainer(rw, tt.opts...)
			if err != nil {
				t.Fatalf("failed to load container: %v", err)
			}

			if err := f.UnloadContainer(); err != nil {
				t.Errorf("failed to unload container: %v", err)
			}
		})
	}
}

func TestLoadContainerFpMock(t *testing.T) {
	// This test is using mockSifReadWriter to verify that the code
	// is not making assumptions regading the behavior of the
	// ReadWriter it's getting, as mockSifReadWriter implements a
	// very dumb buffer. This specific test could be exteded to test
	// for more error conditions as it would be possible to report
	// errors from cases where it would be otherwise hard to do so
	// (e.g. Seek, ReadAt or Truncate reporting errors).

	// Load a valid SIF file to test the happy path.
	content, err := os.ReadFile(filepath.Join(corpus, "one-group.sif"))
	if err != nil {
		t.Fatalf("failed to read file: %v", err)
	}

	rw := NewBuffer(content)

	fimg, err := LoadContainer(rw, OptLoadWithFlag(os.O_RDONLY))
	if err != nil {
		t.Error("LoadContainerFp(fp, true):", err)
	}

	if err = fimg.UnloadContainer(); err != nil {
		t.Error("fimg.UnloadContainer():", err)
	}
}

func TestLoadContainerInvalidMagic(t *testing.T) {
	// Load a valid SIF file ...
	content, err := os.ReadFile(filepath.Join(corpus, "one-group.sif"))
	if err != nil {
		t.Fatalf("failed to read file: %v", err)
	}

	// ... and edit the magic to make it invalid. Instead of
	// exploring all kinds of invalid, simply mess with the last
	// byte, as this would catch off-by-one errors in the code.
	copy(content[hdrLaunchLen:hdrLaunchLen+hdrMagicLen], "SIF_MAGIX")

	rw := NewBuffer(content)

	fimg, err := LoadContainer(rw, OptLoadWithFlag(os.O_RDONLY))
	if err == nil {
		// unload the container in case it's loaded, ignore
		// any errors
		_ = fimg.UnloadContainer()
		t.Errorf(`LoadContainerFp(fp, true) did not report an error for a container with invalid magic.`)
	}
}

func TestLoadContainerInvalidHeader(t *testing.T) {
	content, err := os.ReadFile(filepath.Join(corpus, "one-group.sif"))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		modify  func(h *header, rd *rawDescriptor)
		wantErr error
	}{
		{
			"NegativeDescriptorsTotal",
			func(h *header, _ *rawDescriptor) { h.DescriptorsTotal = -1 },
			errInvalidDescriptorTable,
		},
		{
			"HugeDescriptorsTotal",
			func(h *header, _ *rawDescriptor) { h.DescriptorsTotal = 1 << 31 },
			errInvalidDescriptorTable,
		},
		{
			"DescriptorsSizeMismatch",
			func(h *header, _ *rawDescriptor) { h.DescriptorsSize-- },
			errInvalidDescriptorTable,
		},
		{
			"NegativeDescriptorsOffset",
			func(h *header, _ *rawDescriptor) { h.DescriptorsOffset = -1 },
			errInvalidDescriptorTable,
		},
		{
			"DescriptorsPastEnd",
			func(h *header, _ *rawDescriptor) { h.DescriptorsOffset = int64(len(content)) },
			errInvalidDescriptorTable,
		},
		{
			"NegativeObjectSize",
			func(_ *header, rd *rawDescriptor) { rd.Size = -1 },
			errObjectOutOfBounds,
		},
		{
			"NegativeObjectOffset",
			func(_ *header, rd *rawDescriptor) { rd.Offset = -1 },
			errObjectOutOfBounds,
		},
		{
			"ObjectPastEnd",
			func(_ *header, rd *rawDescriptor) { rd.Size = int64(len(content)) },
			errObjectOutOfBounds,
		},
		{
			"ObjectOffsetOverflow",
			func(_ *header, rd *rawDescriptor) { rd.Offset = 1<<63 - 1 },
			errObjectOutOfBounds,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := append([]byte(nil), content...)

			var h header
			if err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &h); err != nil {
				t.Fatal(err)
			}
			descOff := h.DescriptorsOffset
			var rd rawDescriptor
			if err := binary.Read(bytes.NewReader(b[descOff:]), binary.LittleEndian, &rd); err != nil {
				t.Fatal(err)
			}
			if !rd.Used {
				t.Fatal("first descriptor of test image is unused")
			}

			tt.modify(&h, &rd)

			var buf bytes.Buffer
			if err := binary.Write(&buf, binary.LittleEndian, h); err != nil {
				t.Fatal(err)
			}
			copy(b, buf.Bytes())
			buf.Reset()
			if err := binary.Write(&buf, binary.LittleEndian, rd); err != nil {
				t.Fatal(err)
			}
			copy(b[descOff:], buf.Bytes())

			f, err := LoadContainer(NewBuffer(b))
			if err == nil {
				_ = f.UnloadContainer()
			}
			if got, want := err, tt.wantErr; !errors.Is(got, want) {
				t.Errorf("got error %v, want %v", got, want)
			}
		})
	}
}

func FuzzLoadContainer(f *testing.F) {
	images, err := filepath.Glob(filepath.Join(corpus, "*.sif"))
	if err != nil {
		f.Fatal(err)
	}
	for _, path := range images {
		b, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		fimg, err := LoadContainer(NewBuffer(b))
		if err != nil {
			return
		}
		ds, err := fimg.GetDescriptors()
		if err != nil {
			return
		}
		for _, d := range ds {
			if _, err := d.GetData(); err != nil {
				t.Errorf("descriptor %d: %v", d.ID(), err)
			}
		}
	})
}
