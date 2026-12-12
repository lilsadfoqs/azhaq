package main

import "flag"

// runOptions is shared by run and the commands that delegate to mapTarget.
type runOptions struct {
	inputs  runInputsOptions
	browser runBrowserOptions
	scope   runScopeOptions
	archive runArchiveOptions
	web     runWebOptions
	output  runOutputOptions
	limits  runLimitsOptions
	names   runNamesOptions
	ports   runPortsOptions
	checks  runChecksOptions
	access  runAccessOptions
}

// Preserve registration order for aliases and shared defaults.
func (o *runOptions) register(fs *flag.FlagSet) {
	o.inputs.register(fs)
	o.browser.register(fs)
	o.scope.register(fs)
	o.archive.register(fs)
	o.web.register(fs)
	o.output.register(fs)
	o.limits.register(fs)
	o.names.register(fs)
	o.ports.register(fs)
	o.checks.register(fs)
	o.access.register(fs)
}
