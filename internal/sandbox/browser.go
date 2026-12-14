package sandbox

const (
	// BrowserTitle is what the sandbox's headless browser is called in
	// the window.
	BrowserTitle = "Web Test Browser"
	// BrowserServer is the name of the MCP server by which an agent
	// drives the sandbox's Web Test Browser.
	BrowserServer = "browser"
	// BrowserPort is the loopback TCP port in the workstation on which
	// the Web Test Browser speaks the Chrome DevTools Protocol.
	BrowserPort = 9222
)
