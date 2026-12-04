package sandbox

// A sandbox's ACP Bridge passes the messages of the Agent Client
// Protocol between an ACP client on this Mac and an agent in the
// sandbox's workstation: one JSON value on a line of its own, each way,
// as on a sandbox's Link. A workstation is not trusted, so a line of
// either stream is bounded before it is read as JSON.

// ACPMaxLine bounds one message of the Agent Client Protocol as it
// arrives: a prompt may hold a picture, and no message is larger than
// a few of them.
const ACPMaxLine = 16 << 20
