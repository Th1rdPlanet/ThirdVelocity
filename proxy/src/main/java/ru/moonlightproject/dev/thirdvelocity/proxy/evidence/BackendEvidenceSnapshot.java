package ru.moonlightproject.dev.thirdvelocity.proxy.evidence;

import java.util.List;

public record BackendEvidenceSnapshot(List<BackendEvidence> recent, boolean correlated,
                                      int keepAlivePing, int transactionPing) {
  public BackendEvidenceSnapshot {
    recent = List.copyOf(recent);
  }
}
