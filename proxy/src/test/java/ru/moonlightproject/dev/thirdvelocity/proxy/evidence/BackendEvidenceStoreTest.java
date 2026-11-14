package ru.moonlightproject.dev.thirdvelocity.proxy.evidence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class BackendEvidenceStoreTest {

  @Test
  void correlatesIndependentSourcesOnlyInsideWindow() {
    UUID player = UUID.randomUUID();
    Instant now = Instant.parse("2026-11-02T12:00:00Z");
    BackendEvidenceStore store = new BackendEvidenceStore(Duration.ofSeconds(30), 20);
    store.record(evidence(player, "grim", "Simulation", now.minusSeconds(12)));
    assertFalse(store.snapshot(player, now).correlated());

    store.record(evidence(player, "vulcan", "KillAura", now.minusSeconds(3)));
    BackendEvidenceSnapshot snapshot = store.snapshot(player, now);
    assertTrue(snapshot.correlated());
    assertEquals(2, snapshot.recent().size());
    assertEquals(42, snapshot.transactionPing());

    assertFalse(store.snapshot(player, now.plusSeconds(40)).correlated());
    assertTrue(store.snapshot(player, now.plusSeconds(40)).recent().isEmpty());
  }

  @Test
  void capsPerPlayerMemoryAndRejectsUnknownSources() {
    UUID player = UUID.randomUUID();
    Instant now = Instant.now();
    BackendEvidenceStore store = new BackendEvidenceStore(Duration.ofMinutes(1), 2);
    store.record(evidence(player, "grim", "A", now.minusSeconds(2)));
    store.record(evidence(player, "vulcan", "B", now.minusSeconds(1)));
    store.record(evidence(player, "grim", "C", now));
    assertEquals(2, store.snapshot(player, now).recent().size());
  }

  private static BackendEvidence evidence(UUID player, String source, String check, Instant time) {
    return new BackendEvidence(player, source, check, 4.0, 0.9, time, 30, 42, "vanilla", "1.21.11");
  }
}
