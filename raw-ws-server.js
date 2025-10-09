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
  /* as soon as the client tries to connect with the server we send a response header to upgrade
  the protocol to ws */
  res.writeHead(404);
  res.end("Please upgrade to websocket!");
});

const buildFrame = ({ opcode, payload = Buffer.alloc(0), fin = true }) => {
  const first = (fin ? 0x80 : 0x00) | (opcode & 0x0f); // making up the first byte
  const len = payload.length;
  if (len < 126) {
    return Buffer.concat([Buffer.from([first, len]), payload]); // if the payload length is less than 126
    // we send only the 2 bytes header and the data
  } else if (len <= 0xffff) {
    const h = Buffer.alloc(4);
    h[0] = first;
    h[1] = 126; // setting the 2nd byte as 126 so that the client will know how to parse it
    h.writeUInt16BE(len, 2); // write actual length at offset 2
    return Buffer.concat([h, payload]);
  } else {
    const h = Buffer.alloc(10);
    h[0] = first;
    h[1] = 127; // setting the 2nd byte as 127 so that the client will know how to parse it
    h.writeUInt32BE(0, 2); // high 4 bytes = 0 (not handling >4GB)
    h.writeUInt32BE(len, 6); // low 4 bytes = actual length
    return Buffer.concat([h, payload]);
  }
};

const send = (socket, opcode, payload) => {
  console.log("ok");
  socket.write(buildFrame({ opcode, payload }));
}; // for sending the response

const parseFrames = (buffer, onFrame) => {
  let offset = 0; // defining a variable "offset" to iterate through the whole buffer
  // byte by byte and capture the frame

  /* Looping through the whole buffer, because we dont know how many frames do we have in the stream
    we are sayung >= 2 because a min of 2 bytes are required to have a frame
  */
  while (buffer.length - offset >= 2) {
    const b0 = buffer[offset]; // retriving the first byte
    const b1 = buffer[offset + 1]; // retrieving the second byte
    /* 
      The first byte in our case "b0" has 1 bit which is for FIN and 3 reserved bits and 4 bits for opcode
    */
    /*
      The second byte in our case "b1" has 1 bit which is for MASk (tells whether the data is masked)
      or not and the other 7 bits tells the length of the payload data.
    */

    const fin = (b0 & 0x80) !== 0; // retrieving the first bit and checking whether its the last frame or not
    const opcode = b0 & 0xf; // retrieving the op code
    const masked = (b1 & 0x80) !== 0; // retrieving the first bit and checking whether the payload is masked or not
    let len = b1 & 0x7f;

    let pos = offset + 2;

    /* Below we are checking the length of the payload data.
      In WebSocket frames, the payload length field has special meaning:
      - If it is <= 125, that value is the actual payload length.
      - If it is 126, then the next 2 bytes represent the payload length.
      - If it is 127, then the next 8 bytes represent the payload length.
      We use this check to correctly interpret the frame structure
      and know how many bytes to read for the payload. */

    if (len === 126) {
      if (buffer.length - pos < 2) break; // if the buffer only has 2 bytes then we will brake, as it dont have any payload
      len = buffer.readUInt16BE(pos);
      pos += 2;
    } else if (len === 127) {
      if (buffer.length - pos < 8) break;
      const hi = buffer.readUInt16BE(pos);
      const lo = buffer.readUInt16BE(pos + 4);
      pos += 8;

      if (hi !== 0) throw new Error("Frame > 4gb");
      len = lo >>> 0;
    }

    let maskKey;
    if (masked) {
      if (buffer.length - pos < 4) break; // checking whether we have masked key or not, because masked key is of 4 bytes
      maskKey = buffer.subarray(pos, pos + 4);
      pos += 4;
    }

    if (buffer.length - pos < len) break;
    let payload = buffer.subarray(pos, pos + len); // getting the payload data

    if (masked) {
      const output = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) {
        output[i] = payload[i] ^ maskKey[i % 4]; // unmasking the payload data
      }
      payload = output;
    }

    const frame = { fin, opcode, payload }; // yayaya we found a full frame
    onFrame(frame);

    //moving to the last bit of the buffer and continue reading, there may be more frames to parse
    offset = pos + len;
  }
  // we may get half of a frame so lefovers are important
  return buffer.subarray(offset); // leftover bytes (partial frame)
};

/* as soon as the upgrade protocol hits the server below function will be executed.
 we are now playing with raw tcp */
server.on("upgrade", (req, socket, head) => {
  // we will now check all the basic handshake - whether this is a real valid ws request or not
  const upgrade = (req.headers.upgrade || "").toLowerCase(); // this header value tells to which protocol to upgrade to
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
  socket.setNoDelay(
    true
  ); /* this is to bypass the nagle's algorithm - which means the server waits to
    for more data to fill in the buffer and then send the response
     but by calling this method, the response immediately leaves the server /*

  /* questionn might arise that why do we need to send this Sec-WebSocket-Accept header and a value
    to it?
    Without Sec-WebSocket-Accept, bad things could happen:
    A regular HTTP server (that doesn’t understand WebSockets) could accidentally look like it upgraded just by echoing back some header.
    Attackers could trick a client into thinking it has a secure WebSocket when in fact it’s just HTTP.
    The GUID + hash combo makes it practically impossible for a non-WebSocket server to fake. */

  // <------ The Upgradation ends here ------>

  let leftover = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
  /*  Ensuring leftOverHeaders is always a Buffer:
      If head exists and is non-empty, wrap it in a Buffer.
      Otherwise, use an empty Buffer.
      This guarantees consistent handling of leftover header data
      when parsing streams or partial requests.
     
      when reading from a stream (like a socket), data doesn’t always arrive in one clean chunk.
      Sometimes we get half a message.
      Sometimes we get a message plus a piece of the next one.
      Sometimes nothing at all.

      So we need buffer to check the previous left overs so that we can append it to the latest data
      which came.
  */

  let textBuf = null;

  const onFrame = (wsFrame) => {
    switch (wsFrame.opcode) {
      case OPC.TEXT: {
        textBuf = textBuf
          ? Buffer.concat([textBuf, wsFrame.payload])
          : wsFrame.payload;

        if (wsFrame.fin) {
          const msg = textBuf.toString("utf8");
          console.log(`Client sent a msg: ${msg}`);
          send(socket, OPC.TEXT, Buffer.from(msg, "utf8")); // brodcasting it back to the client
          textBuf = null;
        }
        break;
      }
      case OPC.CONT: {
        if (!textBuf) textBuf = Buffer.alloc(0);
        textBuf = Buffer.concat([textBuf, wsFrame.payload]);
        if (fin) {
          const msg = textBuf.toString("utf8");
          console.log(`Client send a msg: ${msg}`);
          send(socket, OPC.TEXT, Buffer.from(msg, "utf8")); // brodcasting it back to the client
          textBuf = null;
        }
        break;
      }
      case OPC.BIN:
        console.log(`Client BIN ${wsframe.payload.length} bytes`);
        send(socket, OPC.BIN, wsFrame.payload); // optional echo
        break;
      case OPC.PING:
        send(socket, OPC.PONG, wsFrame.payload);
        break;
      case OPC.CLOSE:
        // Echo CLOSE and end TCP socket
        socket.write(
          buildFrame({ opcode: OPC.CLOSE, payload: wsFrame.payload })
        );
        socket.end();
        break;
      default:
        break;
    }
  };

  const onBytes = (chunk) => {
    /* when the client send any data it comes from tcp as chunks of bytes - so chunk here means raw bytes of data */
    leftover = Buffer.concat([leftover, chunk]); // if there's any left over we are concatinating it with the new data

    try {
      leftover = parseFrames(leftover, onFrame);
    } catch (error) {}
  };

  if (leftover.length) {
    onBytes(Buffer.alloc(0));
  }

  socket.on("data", onBytes);
  socket.on("end", () => socket.end());
  socket.on("error", () => socket.destroy());
});

const PORT = 8080;
server.listen(PORT, () => {
  console.log(`WebSocket Server listening on port:${PORT}`);
});
