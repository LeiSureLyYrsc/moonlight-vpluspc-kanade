#pragma once

#ifndef KANADESIDECAR_H
#define KANADESIDECAR_H

#include <QByteArray>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>

#include "kanaderuntime.h"

namespace Kanade {

constexpr int kTransportMaxMessageBytes = 8192;
constexpr int kSidecarProtocolVersion = 1;
int embeddedTransportSelfTest();
QJsonObject decodeTransportMessage(const QByteArray& payload);

// --- Activation proof (OpenSSL Ed25519) -------------------------------------

//: Signs a canonical `session-activation-v1` message (built by
//: KanadeSession::activationMessage(), the single implementation shared with the
//: server contract) using the installation seed (canonical standard base64 of 32
//: raw bytes).  Returns the canonical standard-base64 (padded) 64-byte proof, or
//: empty on any failure (including a build without OpenSSL).  Keeping only the
//: signer here means the message format cannot drift between the two modules.
QByteArray signActivationProof(const QByteArray& seedBase64, const QByteArray& message);

// --- Launch plan ------------------------------------------------------------

// One immutable, fully validated launch+bind plan, derived from the runtime
// manifest only (never from QML, the device directory or a session snapshot).
struct SidecarPlan {
    QString hostId;                // canonical UUID4
    QString hostInstallationId;    // canonical UUID4
    int hostKeyVersion = 0;        // >= 1
    QByteArray hostPublicKey;      // canonical standard base64 of 32 raw bytes

    QString localQuic;             // "<lab ipv4>:<port>" for the outer transport
    QString peerQuic;              // "<lab ipv4>:<port>" for the outer transport
    int handshakeTimeoutMs = 0;
};

enum class SidecarFault {
    None = 0,
    NotConfigured,
    ExecutableUnverified,
    LaunchFailed,
    PeerNotProven,
    PipeUnavailable,
    PipeLost,
    ProtocolViolation,
    PeerRejected,
    ReadyTimeout,
    Stopped
};

QString sidecarFaultReason(SidecarFault fault);

class KanadeSidecar : public QObject {
    Q_OBJECT
public:
    enum class State {
        Idle,
        Launching,
        Handshaking,
        Prepared, // sidecar answered `prepared`
        Channeled, // exporter received; activation with Kanade may proceed
        Ready,     // sidecar answered `ready` ONLY after an actual listen
        Stopping,
        Stopped,
        Failed
    };
    Q_ENUM(State)

    explicit KanadeSidecar(QObject* parent = nullptr);
    ~KanadeSidecar() override;

    // Validates and stores the plan.  Refuses while an association is live.
    bool configure(const SidecarPlan& plan, QString* reasonOut = nullptr);

    bool isConfigured() const { return m_configured; }
    State state() const { return m_state; }
    SidecarFault fault() const { return m_fault; }
    QByteArray channelBinding() const { return m_channelBinding; }
    quint64 channelSequence() const { return m_channelSequence; }
    // Monotonic sequence of accepted inbound frames (0 before any).  This is
    // what a ReadyProof's eventSequence is taken from.
    quint64 inboundSequence() const { return m_inboundSequence; }

    // Starts one association.  absoluteDeadlineMs is an ABSOLUTE
    // GetTickCount64()-based instant, never a relative duration.
    // localSeed is the Ed25519 installation seed (canonical base64); it is held
    // in memory only, never logged, and sent only to the linked ABI.
    void start(const QString& sessionId, const QString& runId, const QByteArray& localSeed,
               qint64 absoluteDeadlineMs);

    // Absolute deadline updates.  Equal/lower values are ignored locally and
    // must also be refused by the sidecar (no extension from either end).
    void authorize(qint64 absoluteDeadlineMs);
    void renewLease(qint64 absoluteDeadlineMs);

    // Request orderly stop; the worker synchronously closes its ABI handle.
    void stopSidecar();

signals:
    void stateChanged(Kanade::KanadeSidecar::State state);
    // Exporter digest (32 raw bytes) negotiated with the peer.
    void channelReady(const QByteArray& exporter);
    // Emitted only after the sidecar reports it actually listens.
    void ready();
    void faulted(Kanade::SidecarFault fault, const QString& reason);
    void stopped();

private:
    class Worker;
    class Thread;

    void setState(State state);
    void fail(SidecarFault fault, const QString& reason);

    SidecarPlan m_plan;
    State m_state = State::Idle;
    SidecarFault m_fault = SidecarFault::None;
    QByteArray m_channelBinding;
    quint64 m_channelSequence = 0;
    bool m_configured = false;
    quint64 m_inboundSequence = 0;
    qint64 m_lastDeadlineMs = 0;
    bool m_authorized = false;

    Worker* m_worker = nullptr;
    Thread* m_thread = nullptr;
};

} // namespace Kanade

#endif // KANADESIDECAR_H
