package sandbox

const (
	// BrowserTitle is what the sandbox's headless browser is called in
	// the window.
	BrowserTitle = "Web Test Browser"
	// BrowserServer is the name of the MCP server by which an agent
	// drives the sandbox's Web Test Browser.
	BrowserServer = "browser"
	// BrowserPort is the loopback TCP port in the workstation on which
	// the user's Web Test Browser window speaks the Chrome DevTools
	// Protocol (shown in the Viewport).
	BrowserPort = 9222
	// AgentBrowserPort is the loopback TCP port in the workstation on
	// which the agent's Web Test Browser window speaks the Chrome
	// DevTools Protocol (driven through BrowserServer).
	AgentBrowserPort = 9223
)
