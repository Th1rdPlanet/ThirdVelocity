package ru.moonlightproject.dev.thirdvelocity.proxy.evidence;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.UUID;

public final class BackendEvidenceCodec {
  public static final String CHANNEL = "rahu:evidence";
  private static final int MAGIC = 0x52414855;
  private static final int VERSION = 1;
  private static final int MAX_PAYLOAD = 8192;

  private BackendEvidenceCodec() {
  }

  public static byte[] encode(BackendEvidence evidence) {
    try {
      ByteArrayOutputStream bytes = new ByteArrayOutputStream(256);
      DataOutputStream out = new DataOutputStream(bytes);
      out.writeInt(MAGIC);
      out.writeByte(VERSION);
      out.writeLong(evidence.playerId().getMostSignificantBits());
      out.writeLong(evidence.playerId().getLeastSignificantBits());
      out.writeUTF(evidence.source());
      out.writeUTF(evidence.check());
      out.writeDouble(evidence.violations());
      out.writeDouble(evidence.confidence());
      out.writeLong(evidence.timestamp().toEpochMilli());
      out.writeInt(evidence.keepAlivePing());
      out.writeInt(evidence.transactionPing());
      out.writeUTF(evidence.brand());
      out.writeUTF(evidence.version());
      out.flush();
      byte[] payload = bytes.toByteArray();
      if (payload.length > MAX_PAYLOAD) {
        throw new IllegalArgumentException("Backend evidence payload is too large");
      }
      return payload;
    } catch (IOException error) {
      throw new IllegalArgumentException("Could not encode backend evidence", error);
    }
  }

  public static BackendEvidence decode(byte[] payload) {
    if (payload == null || payload.length < 5 || payload.length > MAX_PAYLOAD) {
      throw new IllegalArgumentException("Invalid backend evidence payload size");
    }
    try {
      DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload));
      if (in.readInt() != MAGIC || in.readUnsignedByte() != VERSION) {
        throw new IllegalArgumentException("Unsupported backend evidence payload");
      }
      UUID player = new UUID(in.readLong(), in.readLong());
      BackendEvidence result = new BackendEvidence(player, in.readUTF(), in.readUTF(), in.readDouble(),
          in.readDouble(), Instant.ofEpochMilli(in.readLong()), in.readInt(), in.readInt(),
          in.readUTF(), in.readUTF());
      if (in.available() != 0) {
        throw new IllegalArgumentException("Trailing backend evidence data");
      }
      return result;
    } catch (IOException error) {
      throw new IllegalArgumentException("Malformed backend evidence payload", error);
    }
  }
}
