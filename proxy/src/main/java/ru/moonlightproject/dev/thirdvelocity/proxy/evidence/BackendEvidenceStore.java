package ru.moonlightproject.dev.thirdvelocity.proxy.evidence;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public final class BackendEvidenceStore {
  private final Duration window;
  private final int maxPerPlayer;
  private final Map<UUID, Deque<BackendEvidence>> evidence = new ConcurrentHashMap<>();

  public BackendEvidenceStore(Duration window, int maxPerPlayer) {
    if (window == null || window.isZero() || window.isNegative() || maxPerPlayer < 1) {
      throw new IllegalArgumentException("Invalid evidence retention settings");
    }
    this.window = window;
    this.maxPerPlayer = maxPerPlayer;
  }

  public void record(BackendEvidence item) {
    Deque<BackendEvidence> queue = evidence.computeIfAbsent(item.playerId(), ignored -> new ArrayDeque<>());
    synchronized (queue) {
      queue.addLast(item);
      while (queue.size() > maxPerPlayer) {
        queue.removeFirst();
      }
    }
  }

  public BackendEvidenceSnapshot snapshot(UUID playerId, Instant now) {
    Deque<BackendEvidence> queue = evidence.get(playerId);
    if (queue == null) {
      return new BackendEvidenceSnapshot(List.of(), false, -1, -1);
    }
    List<BackendEvidence> recent;
    synchronized (queue) {
      Instant cutoff = now.minus(window);
      queue.removeIf(item -> item.timestamp().isBefore(cutoff));
      recent = new ArrayList<>(queue);
      if (queue.isEmpty()) {
        evidence.remove(playerId, queue);
      }
    }
    recent.sort(Comparator.comparing(BackendEvidence::timestamp));
    boolean grim = recent.stream().anyMatch(item -> item.source().equals("grim"));
    boolean vulcan = recent.stream().anyMatch(item -> item.source().equals("vulcan"));
    BackendEvidence connection = recent.stream().filter(item -> item.source().equals("grim"))
        .max(Comparator.comparing(BackendEvidence::timestamp)).orElse(null);
    return new BackendEvidenceSnapshot(recent, grim && vulcan,
        connection == null ? -1 : connection.keepAlivePing(),
        connection == null ? -1 : connection.transactionPing());
  }

  public void remove(UUID playerId) {
    evidence.remove(playerId);
  }
}
