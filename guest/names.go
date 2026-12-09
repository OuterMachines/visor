package visor

type Names struct {
	Log             string
	Host            string
	Machine         string
	Owner           string
	LinkProtocol    string
	GuestExecutable string
	DialArgument    string
	BootDialFile    string
	SetupFolder     string
	EgressAnchor    string
	WorkspaceRoot   string
	ServiceDomain   string
	ServiceVariable string
}

var agentNames = defaultNames()

func defaultNames() Names {
	return Names{
		Log:             "visor-agent",
		Host:            "host",
		Machine:         "machine",
		Owner:           "its host",
		LinkProtocol:    "visor.link.v1",
		GuestExecutable: defaultGuestExecutable,
		DialArgument:    "visor.dial=",
		BootDialFile:    "/private/var/run/visor-boot/dial",
		SetupFolder:     defaultSetupFolder,
		EgressAnchor:    defaultEgressAnchor,
		WorkspaceRoot:   "/workspace/visor-folders",
		ServiceDomain:   "visor",
		ServiceVariable: "VISOR_SERVICE_",
	}
}

func useNames(extension *Extension) {
	agentNames = defaultNames()
	if extension == nil {
		return
	}
	given := extension.Names
	for _, field := range []struct {
		value *string
		given string
	}{
		{&agentNames.Log, given.Log},
		{&agentNames.Host, given.Host},
		{&agentNames.Machine, given.Machine},
		{&agentNames.Owner, given.Owner},
		{&agentNames.LinkProtocol, given.LinkProtocol},
		{&agentNames.GuestExecutable, given.GuestExecutable},
		{&agentNames.DialArgument, given.DialArgument},
		{&agentNames.BootDialFile, given.BootDialFile},
		{&agentNames.SetupFolder, given.SetupFolder},
		{&agentNames.EgressAnchor, given.EgressAnchor},
		{&agentNames.WorkspaceRoot, given.WorkspaceRoot},
		{&agentNames.ServiceDomain, given.ServiceDomain},
		{&agentNames.ServiceVariable, given.ServiceVariable},
	} {
		if field.given != "" {
			*field.value = field.given
		}
	}
}
