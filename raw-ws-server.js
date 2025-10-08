import http from "http";
import crypto from "crypto";

// opcodes for websockets
const OPC = {
  CONT: 0x0,
  TEXT: 0x1,
  BIN: 0x2,
  CLOSE: 0x8,
  PING: 0x9,
  PONG: 0xa,
};

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"; // this is a constant GUID defined in the ws rfc

const server = http.createServer((req, res) => {
  // as soon as the client tries to connect with the server we send a response header to upgrade
  // the protocol to ws - and to do that we have to set the status code to 404 which stands for
  // upgradation of the protocol.
  res.writeHead(404);
  res.end("Please upgrade to websocket!");
});

// as soon as the upgrade protocol hits the server below function will be executed.
// we are now playing with raw tcp
server.on("upgrade", (req, socket, head) => {
  // we will now check all the basic handshake - whether this is a real valid ws request or not
  const upgrade = (req.wsheaders.upgrade || "").toLowerCase(); // this header value tells to which protocol to upgrade to
  const connection = (req.headers.connection || "").toLowerCase(); // this header value tells that this particular connection is now a request to upgrade it
  const key = req.headers["sec-websocket-key"];
  const version = req.headers["sec-websocket-version"];
  const ok =
    upgrade === "websocket" &&
    connection.split(/,\s*/).includes("upgrade") &&
    key &&
    version === "13"; // validating whether all the handhshake is valid or not
  if (!ok) {
    socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
    socket.destroy();
    return;
  }

  // questionn might arise that why do we need to send this Sec-WebSocket-Accept header and a value
  // to it?
  //   Without Sec-WebSocket-Accept, bad things could happen:
  // A regular HTTP server (that doesn’t understand WebSockets) could accidentally look like it upgraded just by echoing back some header.
  // Attackers could trick a client into thinking it has a secure WebSocket when in fact it’s just HTTP.
  // The GUID + hash combo makes it practically impossible for a non-WebSocket server to fake.
  const accept = crypto
    .createHash("sha1")
    .update(key + WS_GUID)
    .digest("base64");
  // Complete the upgrade
  const responseHeaders = [
    "HTTP/1.1 101 Switching Protocols",
    "Upgrade: websocket",
    "Connection: Upgrade",
    `Sec-WebSocket-Accept: ${accept}`,
    "\r\n",
  ];
  socket.write(responseHeaders.join("\r\n"));
  socket.setNoDelay(true);
});
