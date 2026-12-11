package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const version = "1.0.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gocert", flag.ContinueOnError)
	var flagOutput bytes.Buffer
	fs.SetOutput(&flagOutput)

	var (
		jsonOut     = fs.Bool("json", false, "output JSON instead of text")
		password    = fs.String("password", "", "password for PKCS#12 files or encrypted private keys")
		format      = fs.String("format", "auto", "input format: auto, pem, der or p12")
		showVersion = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "gocert - decode and inspect certificates, keys and PKCS#12 files")
		fmt.Fprintln(fs.Output())
		fmt.Fprintln(fs.Output(), "Usage:")
		fmt.Fprintln(fs.Output(), "  gocert [options] <file>")
		fmt.Fprintln(fs.Output())
		fmt.Fprintln(fs.Output(), `The file may be PEM, DER, CRT, PKCS#12 (.p12/.pfx).
Use "-" to read from standard input.

Options:`)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			stdout.Write(flagOutput.Bytes())
			return 0
		}
		stderr.Write(flagOutput.Bytes())
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "gocert %s\n", version)
		return 0
	}
	if fs.NArg() != 1 {
		fs.Usage()
		stderr.Write(flagOutput.Bytes())
		return 2
	}

	path := fs.Arg(0)
	if *password == "" {
		*password = os.Getenv("GOCERT_PASSWORD")
	}

	data, err := readInput(path, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "gocert: %v\n", err)
		return 1
	}

	name := path
	if path == "-" {
		name = "<stdin>"
	}

	bundle, err := Load(data, LoadOptions{
		Format:   *format,
		Password: *password,
		Name:     name,
	})
	if err != nil {
		fmt.Fprintf(stderr, "gocert: %v\n", err)
		return 1
	}

	if *jsonOut {
		err = WriteJSON(stdout, bundle)
	} else {
		err = WriteText(stdout, bundle)
	}
	if err != nil {
		fmt.Fprintf(stderr, "gocert: %v\n", err)
		return 1
	}
	return 0
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return nil, fmt.Errorf("read standard input: %w", err)
		}
		return data, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}
