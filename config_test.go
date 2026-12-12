package main

import "testing"

func TestASNTextNotation(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  uint32
	}{
		{"64512", 64512},
		{"AS64512", 64512},
		{"as64512", 64512},
		{"1.0", 65536},
		{"AS1.10", 65546},
		{"4200000000", 4200000000},
		{"64086.59904", 4200000000},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := parseASN(tc.input)
			if err != nil || got != tc.want {
				t.Fatalf("parseASN(%q) = %d, %v; want %d", tc.input, got, err, tc.want)
			}
		})
	}
}

func TestASNInvalidNotation(t *testing.T) {
	for _, input := range []string{"", "AS", "0", "AS0", "0.0", "AS0.0", "-1", "1.", "1.2.3", "65536.1", "1.65536", "4294967296"} {
		t.Run(input, func(t *testing.T) {
			if _, err := parseASN(input); err == nil {
				t.Fatalf("parseASN(%q) accepted an invalid AS number", input)
			}
		})
	}
}
