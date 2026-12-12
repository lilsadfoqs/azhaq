package main

import (
	"flag"
	"time"
)

type runOutputOptions struct {
	factsPath    *string
	execCmd      *string
	dbPath       *string
	demo         *bool
	pathsFile    *string
	quiet        *bool
	jsonOut      *bool
	outFile      *string
	storeResp    *bool
	storeRespDir *string
	omitBody     *bool
	stream       *bool
	verbose      *bool
	timeout      *time.Duration
	showObs      *bool
	failCapped   *bool
}

func (o *runOutputOptions) register(fs *flag.FlagSet) {
	o.factsPath = fs.String("facts", "", "JSONL connector facts to ingest before native collectors")
	o.execCmd = fs.String("exec", "", "connector command (seeds on stdin, facts on stdout)")
	o.dbPath = fs.String("db", "", "the workspace, a SQLite file (default: workspace.db in the run's folder under $AZHAQ_HOME/runs, ./.azhaq/runs in the current directory unless set; with AZHAQ_HOME=none a new azhaq-TIME-PID.db in the current directory; or $AZHAQ_DB; query, show and export read it afterwards)")
	o.demo = fs.Bool("demo", false, "run against the built-in fixture server (no internet)")
	o.pathsFile = fs.String("paths", "", "extra path wordlist (one path per line)")
	o.quiet = fs.Bool("quiet", false, "print no map and no progress lines (a line every 10 s while the run works), only the summary (on stderr)")
	o.jsonOut = fs.Bool("json", false, "print the map as JSON lines, and the summary as one JSON object on stderr")
	o.outFile = fs.String("o", "", "also write the rows to this file, as printed (JSON lines with -json), replacing it; with -quiet the file still gets them")
	o.storeResp = fs.Bool("sr", false, "also write each answer a target gave, headers and body as read, to the -srd directory as DIR/HOST/SHA1.txt with an index.txt (katana's -sr); query -fields response_file says where a row's is")
	o.storeRespDir = fs.String("srd", "azhaq_response", "directory for -sr")
	o.omitBody = fs.Bool("ob", false, "with -sr: write the status line and headers only")
	o.stream = fs.Bool("stream", false, "also print each name, address, URL and open port as it is found, once per map row, and each listener as it is named and each proof as it answers (found lines, before the ranked map); azhaq hunt -db FILE in a second shell lists the rows stored so far")
	o.verbose = fs.Bool("v", false, "print a line for every finished task, not only failures")
	o.timeout = fs.Duration("timeout", 0, "stop after this long and keep what was found; azhaq resume continues (0: no limit)")
	o.showObs = fs.Bool("obs", false, "also print the observation log")
	fs.Bool("fail-on-errors", false, "the same as -strict-exit")
	o.failCapped = fs.Bool("fail-on-capped", false, "exit 4 also when the run hit -depth with hints left, or a page held more scripts than -max-scripts reads (the summary says how much was left)")
}
