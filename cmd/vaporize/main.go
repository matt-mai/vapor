package main

import (
	"os"

	"github.com/matt-mai/vapor/internal/catalogue"
	"github.com/matt-mai/vapor/internal/mutation"
)

func main() {
	// A process re-executed as a mutation sandbox worker must not parse arguments:
	// it reads one request from stdin and exits with the script's outcome.
	if mutation.WorkerRequested() {
		os.Exit(mutation.RunWorker(os.Stdin, os.Stdout))
	}
	// A process re-executed as the Git wrapper applies the acquisition file-size
	// bound and execs the host Git with the arguments passed through.
	if catalogue.GitWrapperRequested() {
		os.Exit(catalogue.RunGitWrapper(os.Args[1:]))
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
