package ru.moonlightproject.dev.thirdvelocity.proxy.evidence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class BackendEvidenceCodecTest {

  @Test
  void roundTripsBoundedVersionedPayload() {
    BackendEvidence input = new BackendEvidence(UUID.randomUUID(), "grim", "Simulation", 3.5, 0.9,
        Instant.ofEpochMilli(1234), 25, 31, "vanilla", "1.21.11");
    assertEquals(input, BackendEvidenceCodec.decode(BackendEvidenceCodec.encode(input)));
  }

  @Test
  void rejectsBadMagicAndOversizedPayload() {
    assertThrows(IllegalArgumentException.class, () -> BackendEvidenceCodec.decode(new byte[] {1, 2, 3}));
    assertThrows(IllegalArgumentException.class, () -> BackendEvidenceCodec.decode(new byte[9000]));
  }
}
