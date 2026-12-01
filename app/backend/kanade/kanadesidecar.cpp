#include "producttransport.h"
#include "kanadesidecar.h"

#include "kanaderuntime.h"

#include <QJsonDocument>
#include <QJsonObject>
#include <QMutex>
#include <QMutexLocker>
#include <QStringList>
#include <QThread>

#include <atomic>

#ifdef Q_OS_WIN
#include <qt_windows.h>
#endif

#if defined(Q_OS_WIN) && defined(__has_include)
#if __has_include(<openssl/evp.h>)
#define KANADE_SIDECAR_HAVE_OPENSSL 1
#include <openssl/evp.h>
#endif
#endif

namespace Kanade {

namespace {

const char kTypeKey[] = "type";
const char kVersionKey[] = "version";
const char kSessionIdKey[] = "session_id";
const char kRunIdKey[] = "run_id";
const char kExporterKey[] = "exporter";
const char kDeadlineKey[] = "deadline_ms";
const char kRoleKey[] = "role";
const char kLocalKey[] = "local";
const char kPeerKey[] = "peer";
const char kLocalSeedKey[] = "local_seed";
const char kPeerKeyKey[] = "peer_key";

const QString kTypeStart = QStringLiteral("start");
const QString kTypeAuthorize = QStringLiteral("authorize");
const QString kTypeRenew = QStringLiteral("renew");
const QString kTypeStop = QStringLiteral("stop");
const QString kTypePrepared = QStringLiteral("prepared");
const QString kTypeChannel = QStringLiteral("channel");
const QString kTypeReady = QStringLiteral("ready");

constexpr qint64 kWorkerSliceMs = 50;

bool keySetIsExactly(const QJsonObject& object, const QStringList& keys)
{
    if (object.size() != keys.size()) {
        return false;
    }
    for (const QString& key : keys) {
        if (!object.contains(key)) {
            return false;
        }
    }
    return true;
}

enum class Inbound { Prepared, Channel, Ready, Invalid };

    // Server -> client message classification: exact key set per type.  There is
// deliberately no `error` message: the Go side has none, so a refusal is either
// a terminal status or an unknown/unexpected message, both of which are protocol
// violations handled identically (fail closed, no fabricated state).
Inbound classifyInbound(const QJsonObject& message, QByteArray& exporter)
{
    const QJsonValue typeValue = message.value(QLatin1String(kTypeKey));
    if (!typeValue.isString()) {
        return Inbound::Invalid;
    }
    const QString type = typeValue.toString();
    const QStringList base = { QLatin1String(kVersionKey), QLatin1String(kSessionIdKey),
                               QLatin1String(kRunIdKey), QLatin1String(kTypeKey) };

    if (type == kTypePrepared || type == kTypeReady) {
        if (!keySetIsExactly(message, base)) {
            return Inbound::Invalid;
        }
        return type == kTypePrepared ? Inbound::Prepared : Inbound::Ready;
    }
    if (type == kTypeChannel) {
        QStringList keys = base;
        keys.append(QLatin1String(kExporterKey));
        if (!keySetIsExactly(message, keys)) {
            return Inbound::Invalid;
        }
        const QJsonValue value = message.value(QLatin1String(kExporterKey));
        if (!value.isString()) {
            return Inbound::Invalid;
        }
        const QByteArray text = value.toString().toLatin1();
        const QByteArray raw = QByteArray::fromBase64(
            text, QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors);
        if (raw.size() != 32 || raw.toBase64() != text) {
            return Inbound::Invalid;
        }
        exporter = raw;
        return Inbound::Channel;
    }
    return Inbound::Invalid;
}

// Exact envelope: version 1, canonical lowercase UUID4 session/run ids that
// equal this attempt's.  An uppercase spelling is refused.
bool envelopeMatches(const QJsonObject& message, const QString& sessionId, const QString& runId)
{
    const QJsonValue version = message.value(QLatin1String(kVersionKey));
    if (!version.isDouble() || version.toDouble() != double(kSidecarProtocolVersion)) {
        return false;
    }
    const QJsonValue session = message.value(QLatin1String(kSessionIdKey));
    const QJsonValue run = message.value(QLatin1String(kRunIdKey));
    if (!session.isString() || !run.isString()) {
        return false;
    }
    const QString sessionText = session.toString();
    if (sessionText != sessionId || !isCanonicalUuid4Text(sessionText)) {
        return false;
    }
    const QString runText = run.toString();
    return runText == runId && isCanonicalUuid4Text(runText);
}

} // namespace

// No start message: this tests only the idle ABI lifecycle, not QUIC or streaming.
int embeddedTransportSelfTest()
{
#ifdef KANADE_EMBEDDED_TRANSPORT
    if (!embeddedTransportAvailable() || embeddedTransportIdentity().isEmpty()) {
        return 2;
    }
    uint64_t closedHandle = 0;
    for (int cycle = 0; cycle < 2; ++cycle) {
        const uint64_t handle = kanade_transport_open();
        if (handle == 0) {
            return 3;
        }
        uint8_t buffer[KANADE_TRANSPORT_MAX_FRAME];
        const int32_t idle = kanade_transport_poll(handle, buffer, sizeof(buffer));
        const bool staleClosed = closedHandle == 0 ||
            (closedHandle != handle && kanade_transport_poll(closedHandle, buffer, sizeof(buffer)) < 0);
        kanade_transport_close(handle);
        kanade_transport_close(handle);
        if (idle != 0 || !staleClosed || kanade_transport_poll(handle, buffer, sizeof(buffer)) >= 0) {
            return 4;
        }
        closedHandle = handle;
    }
    return 0;
#else
    return 2;
#endif
}
#undef KANADE_STRINGIFY
#undef KANADE_STRINGIFY_VALUE

QJsonObject decodeTransportMessage(const QByteArray& payload)
{
    if (payload.isEmpty() || payload.size() > kTransportMaxMessageBytes) {
        return {};
    }
    const QJsonDocument document = QJsonDocument::fromJson(payload);
    if (!document.isObject() || document.toJson(QJsonDocument::Compact) != payload) {
        return {};
    }
    return document.object();
}

QByteArray signActivationProof(const QByteArray& seedBase64, const QByteArray& message)
{
#if defined(KANADE_SIDECAR_HAVE_OPENSSL)
    if (seedBase64.size() != 44 || message.isEmpty()) {
        return QByteArray();
    }
    const QByteArray seed = QByteArray::fromBase64(seedBase64);
    if (seed.size() != 32) {
        return QByteArray();
    }
    QByteArray proof;
    EVP_PKEY* key = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char*>(seed.constData()), 32);
    EVP_MD_CTX* ctx = key != nullptr ? EVP_MD_CTX_new() : nullptr;
    if (ctx != nullptr && EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key) == 1) {
        size_t length = 0;
        if (EVP_DigestSign(ctx, nullptr, &length,
                           reinterpret_cast<const unsigned char*>(message.constData()),
                           static_cast<size_t>(message.size()))
                == 1
            && length == 64) {
            proof.resize(static_cast<int>(length));
            if (EVP_DigestSign(ctx, reinterpret_cast<unsigned char*>(proof.data()), &length,
                               reinterpret_cast<const unsigned char*>(message.constData()),
                               static_cast<size_t>(message.size()))
                != 1) {
                proof.clear();
            }
        }
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (proof.size() != 64) {
        return QByteArray();
    }
    return proof.toBase64();
#else
    Q_UNUSED(seedBase64);
    Q_UNUSED(message);
    return QByteArray(); // fail closed when this build has no OpenSSL
#endif
}

QString sidecarFaultReason(SidecarFault fault)
{
    switch (fault) {
    case SidecarFault::None:
        return QStringLiteral("ok");
    case SidecarFault::NotConfigured:
        return QStringLiteral("runtime_unconfigured");
    case SidecarFault::ExecutableUnverified:
        return QStringLiteral("transport_unverified");
    case SidecarFault::LaunchFailed:
        return QStringLiteral("transport_open_failed");
    case SidecarFault::PeerNotProven:
        return QStringLiteral("transport_unverified");
    case SidecarFault::PipeUnavailable:
        return QStringLiteral("transport_closed");
    case SidecarFault::PipeLost:
        return QStringLiteral("transport_closed");
    case SidecarFault::ProtocolViolation:
        return QStringLiteral("transport_protocol_error");
    case SidecarFault::PeerRejected:
        return QStringLiteral("activation_failed");
    case SidecarFault::ReadyTimeout:
        return QStringLiteral("transport_open_failed");
    case SidecarFault::Stopped:
        return QStringLiteral("transport_closed");
    }
    return QStringLiteral("transport_protocol_error");
}

// ---------------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------------

class KanadeSidecar::Worker : public QObject {
    Q_OBJECT
public:
    Worker(SidecarPlan plan, QString sessionId, QString runId, QByteArray localSeed,
           qint64 handshakeDeadlineMs)
        : m_plan(std::move(plan))
        , m_sessionId(std::move(sessionId))
        , m_runId(std::move(runId))
        , m_seed(std::move(localSeed))
        , m_deadlineMs(handshakeDeadlineMs)
    {
    }

    ~Worker() override { m_seed.fill('\0'); }

    void requestAuthorize(qint64 deadlineMs, bool renew)
    {
        QMutexLocker locker(&m_mutex);
        m_pendingDeadline = deadlineMs;
        m_pendingRenew = renew;
        m_hasCommand = true;
    }

    void requestStop() { m_stop.store(true); }

    void execute();

signals:
    void launched();
    void prepared(quint64 sequence);
    void channel(QByteArray exporter, quint64 sequence);
    void ready(quint64 sequence);
    void faulty(Kanade::SidecarFault fault, QString reason);

private:
    bool sendObject(const QJsonObject& object);
    Kanade::SidecarFault handshake(QString& reason);

    SidecarPlan m_plan;
    QString m_sessionId;
    QString m_runId;
    QByteArray m_seed;
    qint64 m_deadlineMs = 0;

    QMutex m_mutex;
    qint64 m_pendingDeadline = 0;
    bool m_pendingRenew = false;
    bool m_hasCommand = false;

    std::atomic<bool> m_stop{ false };

    quint64 m_handle = 0;
    quint64 m_sequence = 0;
    bool m_preparedSeen = false;
    bool m_channelSeen = false;
    bool m_authorizeSent = false;
    bool m_readySeen = false;
};

bool KanadeSidecar::Worker::sendObject(const QJsonObject& object)
{
#ifdef KANADE_EMBEDDED_TRANSPORT
    QByteArray payload = QJsonDocument(object).toJson(QJsonDocument::Compact);
    const bool accepted = !payload.isEmpty() && payload.size() <= kTransportMaxMessageBytes
        && kanade_transport_send(m_handle, reinterpret_cast<const uint8_t*>(payload.constData()),
                                 uint32_t(payload.size())) == 0;
    payload.fill('\0');
    return accepted;
#else
    Q_UNUSED(object);
    return false;
#endif
}

Kanade::SidecarFault KanadeSidecar::Worker::handshake(QString& reason)
{
#ifdef KANADE_EMBEDDED_TRANSPORT
    // Preserve the REM2 envelope; the ABI accepts one raw JSON message per send.
    QJsonObject start;
    start.insert(QLatin1String(kVersionKey), kSidecarProtocolVersion);
    start.insert(QLatin1String(kSessionIdKey), m_sessionId);
    start.insert(QLatin1String(kRunIdKey), m_runId);
    start.insert(QLatin1String(kTypeKey), kTypeStart);
    start.insert(QLatin1String(kRoleKey), QStringLiteral("client"));
    start.insert(QLatin1String(kLocalKey), m_plan.localQuic);
    start.insert(QLatin1String(kPeerKey), m_plan.peerQuic);
    start.insert(QLatin1String(kLocalSeedKey), QString::fromLatin1(m_seed));
    start.insert(QLatin1String(kPeerKeyKey), QString::fromLatin1(m_plan.hostPublicKey));

    if (!sendObject(start)) {
        reason = QStringLiteral("start_not_sent");
        return SidecarFault::PipeLost;
    }

    for (;;) {
        if (m_stop.load()) {
            QJsonObject stop;
            stop.insert(QLatin1String(kVersionKey), kSidecarProtocolVersion);
            stop.insert(QLatin1String(kSessionIdKey), m_sessionId);
            stop.insert(QLatin1String(kRunIdKey), m_runId);
            stop.insert(QLatin1String(kTypeKey), kTypeStop);
            sendObject(stop); // best effort; close is authoritative
            reason = QStringLiteral("stopped");
            return SidecarFault::Stopped;
        }
        if (qint64(GetTickCount64()) >= m_deadlineMs) {
            reason = QStringLiteral("transport_deadline_expired");
            return SidecarFault::ReadyTimeout;
        }
        qint64 deadline = 0;
        bool renew = false;
        bool hasCommand = false;
        {
            QMutexLocker locker(&m_mutex);
            if (m_hasCommand) {
                deadline = m_pendingDeadline;
                renew = m_pendingRenew;
                m_hasCommand = false;
                hasCommand = true;
            }
        }
        if (hasCommand) {
            QJsonObject command;
            command.insert(QLatin1String(kVersionKey), kSidecarProtocolVersion);
            command.insert(QLatin1String(kSessionIdKey), m_sessionId);
            command.insert(QLatin1String(kRunIdKey), m_runId);
            command.insert(QLatin1String(kTypeKey), renew ? kTypeRenew : kTypeAuthorize);
            command.insert(QLatin1String(kDeadlineKey), double(deadline));
            if (!sendObject(command)) {
                reason = QStringLiteral("command_not_sent");
                return SidecarFault::PipeLost;
            }
            m_authorizeSent = true;
            m_deadlineMs = deadline;
        }

        uint8_t buffer[kTransportMaxMessageBytes];
        const int32_t size = kanade_transport_poll(m_handle, buffer, sizeof(buffer));
        if (size < 0) {
            reason = QStringLiteral("transport_closed");
            return SidecarFault::PipeLost;
        }
        if (size == 0) {
            QThread::msleep(kWorkerSliceMs);
            continue;
        }
        if (size > kTransportMaxMessageBytes) {
            reason = QStringLiteral("transport_protocol_error");
            return SidecarFault::ProtocolViolation;
        }
        const QJsonObject message = decodeTransportMessage(
            QByteArray(reinterpret_cast<const char*>(buffer), size));
        {
            if (!envelopeMatches(message, m_sessionId, m_runId)) {
                reason = QStringLiteral("envelope_mismatch");
                return SidecarFault::ProtocolViolation;
            }
            QByteArray exporter;
            const Inbound kind = classifyInbound(message, exporter);
            if (kind == Inbound::Invalid) {
                reason = QStringLiteral("invalid_message");
                return SidecarFault::ProtocolViolation;
            }
            // Only an accepted, envelope-checked frame consumes a sequence
            // number, so a ReadyProof can never cite a rejected frame.
            ++m_sequence;
            switch (kind) {
            case Inbound::Prepared:
                if (m_preparedSeen) {
                    reason = QStringLiteral("duplicate_prepared");
                    return SidecarFault::ProtocolViolation;
                }
                m_preparedSeen = true;
                Q_EMIT prepared(m_sequence);
                break;
            case Inbound::Channel:
                if (!m_preparedSeen || m_channelSeen) {
                    reason = QStringLiteral("unexpected_channel");
                    return SidecarFault::ProtocolViolation;
                }
                m_channelSeen = true;
                Q_EMIT channel(exporter, m_sequence);
                break;
            case Inbound::Ready:
                if (!m_preparedSeen || !m_channelSeen || m_readySeen || !m_authorizeSent) {
                    reason = QStringLiteral("unexpected_ready");
                    return SidecarFault::ProtocolViolation;
                }
                m_readySeen = true;
                Q_EMIT ready(m_sequence);
                break; // authorize/renew/stop still flow
            case Inbound::Invalid:
                // No `error` frame exists in the Go contract: an unrecognized
                // message is a protocol violation, never a reason to guess.
                reason = QStringLiteral("invalid_message");
                return SidecarFault::ProtocolViolation;
            }
        }
    }
#else
    reason = QStringLiteral("transport_unavailable");
    return SidecarFault::NotConfigured;
#endif
}

void KanadeSidecar::Worker::execute()
{
#ifdef KANADE_EMBEDDED_TRANSPORT
    if (embeddedTransportAvailable() && !m_stop.load()) {
        m_handle = kanade_transport_open();
    }
    if (m_handle != 0) {
        Q_EMIT launched();
        QString reason;
        const SidecarFault result = handshake(reason);
        kanade_transport_close(m_handle);
        m_handle = 0;
        if (result != SidecarFault::Stopped) {
            Q_EMIT faulty(result, reason);
        }
    } else if (!m_stop.load()) {
        Q_EMIT faulty(SidecarFault::LaunchFailed, QStringLiteral("transport_open_failed"));
    }
#else
    Q_EMIT faulty(SidecarFault::NotConfigured, QStringLiteral("transport_unavailable"));
#endif
}

// ---------------------------------------------------------------------------
// Thread wrapper
// ---------------------------------------------------------------------------

class KanadeSidecar::Thread : public QThread {
public:
    Thread(Worker* worker, QObject* parent) : QThread(parent), m_worker(worker) {}

protected:
    void run() override { m_worker->execute(); }

private:
    Worker* m_worker;
};

// ---------------------------------------------------------------------------
// KanadeSidecar
// ---------------------------------------------------------------------------

KanadeSidecar::KanadeSidecar(QObject* parent)
    : QObject(parent)
{
}

KanadeSidecar::~KanadeSidecar()
{
    if (m_worker != nullptr) {
        m_worker->requestStop();
    }
    if (m_thread != nullptr) {
        m_thread->wait(); // synchronous ABI close completes before worker destruction
        delete m_thread;
    }
    delete m_worker;
}

bool KanadeSidecar::configure(const SidecarPlan& plan, QString* reasonOut)
{
    if (m_state == State::Launching || m_state == State::Handshaking
        || m_state == State::Prepared || m_state == State::Channeled
        || m_state == State::Ready || m_state == State::Stopping || m_thread != nullptr) {
        if (reasonOut != nullptr) {
            *reasonOut = QStringLiteral("transport_busy");
        }
        return false;
    }

    // Both outer endpoints are the reviewed lab interface: numeric IPv4, never
    // loopback (a loopback UDP socket cannot reach the peer), and never the same
    // address on both ends.  GameStream's own 127.0.0.1 binds are the sidecar's
    // business and are not part of this plan.
    ManagedQuicEndpoint localEndpoint;
    ManagedQuicEndpoint peerEndpoint;
    const bool endpointsParsed = parseNumericEndpoint(plan.localQuic, localEndpoint)
        && parseNumericEndpoint(plan.peerQuic, peerEndpoint)
        && localEndpoint.ipv4 != QStringLiteral("127.0.0.1")
        && peerEndpoint.ipv4 != QStringLiteral("127.0.0.1")
        && localEndpoint.ipv4 != peerEndpoint.ipv4
        && !isForbiddenOuterPort(localEndpoint.port)
        && !isForbiddenOuterPort(peerEndpoint.port)
        && plan.localQuic != plan.peerQuic;

    const bool ok = embeddedTransportAvailable() && isCanonicalUuid4Text(plan.hostId)
        && isCanonicalUuid4Text(plan.hostInstallationId) && plan.hostKeyVersion >= 1
        && isCanonicalEd25519PublicKey(plan.hostPublicKey) && endpointsParsed
        && plan.handshakeTimeoutMs >= kManagedMinHandshakeMs
        && plan.handshakeTimeoutMs <= kManagedMaxHandshakeMs;
    if (!ok) {
        if (reasonOut != nullptr) {
            *reasonOut = QStringLiteral("runtime_config_invalid");
        }
        return false;
    }
    m_plan = plan;
    m_configured = true;
    m_fault = SidecarFault::None;
    setState(State::Idle);
    return true;
}

void KanadeSidecar::start(const QString& sessionId, const QString& runId,
                          const QByteArray& localSeed, qint64 absoluteDeadlineMs)
{
    if (!isConfigured()) {
        fail(SidecarFault::NotConfigured, QStringLiteral("not_configured"));
        return;
    }
    if (m_state == State::Launching || m_state == State::Handshaking
        || m_state == State::Prepared || m_state == State::Channeled
        || m_state == State::Ready || m_state == State::Stopping || m_thread != nullptr) {
        return;
    }
    if (!isCanonicalUuid4Text(sessionId) || !isCanonicalUuid4Text(runId)) {
        fail(SidecarFault::ProtocolViolation, QStringLiteral("envelope_invalid"));
        return;
    }
    if (!isCanonicalEd25519PublicKey(localSeed)
        || !isCanonicalEd25519PublicKey(m_plan.hostPublicKey)) {
        fail(SidecarFault::ExecutableUnverified, QStringLiteral("seed_invalid"));
        return;
    }
    qint64 now = 0;
#ifdef Q_OS_WIN
    now = qint64(GetTickCount64());
#endif
    if (absoluteDeadlineMs <= now) {
        fail(SidecarFault::ReadyTimeout, QStringLiteral("deadline_invalid"));
        return;
    }
    // The bootstrap deadline only bounds launch/handshake; the sidecar's relay
    // window is armed later by the single `authorize`.  A handshake may not
    // borrow the lease's 90 s window.
    const qint64 handshakeDeadline =
        qMin<qint64>(absoluteDeadlineMs, now + m_plan.handshakeTimeoutMs);

    m_channelBinding.clear();
    m_inboundSequence = 0;
    m_channelSequence = 0;
    m_lastDeadlineMs = 0;
    m_authorized = false;
    m_fault = SidecarFault::None;

    auto* worker = new Worker(m_plan, sessionId, runId, localSeed, handshakeDeadline);
    connect(worker, &Worker::launched, this, [this] {
        if (m_state == State::Launching) {
            setState(State::Handshaking);
        }
    });
    connect(worker, &Worker::prepared, this, [this](quint64 sequence) {
        m_inboundSequence = sequence;
        if (m_state == State::Handshaking) {
            setState(State::Prepared);
        }
    });
    connect(worker, &Worker::channel, this, [this](QByteArray exporter, quint64 sequence) {
        m_inboundSequence = sequence;
        if (m_state == State::Prepared) {
            m_channelBinding = exporter;
            m_channelSequence = sequence;
            setState(State::Channeled);
            Q_EMIT channelReady(exporter);
        }
    });
    connect(worker, &Worker::ready, this, [this](quint64 sequence) {
        m_inboundSequence = sequence;
        if (m_state == State::Channeled) {
            setState(State::Ready);
            Q_EMIT ready();
        }
    });
    connect(worker, &Worker::faulty, this,
            [this](SidecarFault sidecarFault, QString reason) { fail(sidecarFault, reason); });
    m_worker = worker;
    m_thread = new Thread(worker, this);
    connect(m_thread, &QThread::finished, this, [this] {
        delete m_worker;
        m_worker = nullptr;
        m_thread->deleteLater();
        m_thread = nullptr;
        if (m_state != State::Failed && m_state != State::Stopped) {
            setState(State::Stopped);
            Q_EMIT stopped();
        }
    });
    setState(State::Launching);
    m_thread->start();
}

void KanadeSidecar::authorize(qint64 absoluteDeadlineMs)
{
    // The sidecar's own state machine accepts `authorize` EXACTLY ONCE, only
    // after it reported `channel`, and only while the admitted window is at
    // most 90 s ahead.  Sending it earlier is a protocol failure at the peer,
    // so it is refused locally too.
    if (m_worker == nullptr || m_authorized) {
        return;
    }
    if (m_state != State::Channeled && m_state != State::Ready) {
        return;
    }
    qint64 now = 0;
#ifdef Q_OS_WIN
    now = qint64(GetTickCount64());
#endif
    if (absoluteDeadlineMs <= now || absoluteDeadlineMs - now > 90000) {
        return; // outside the admitted window: never sent, never clamped
    }
    if (absoluteDeadlineMs <= m_lastDeadlineMs) {
        return;
    }
    m_authorized = true;
    m_lastDeadlineMs = absoluteDeadlineMs;
    m_worker->requestAuthorize(absoluteDeadlineMs, /*renew=*/false);
}

void KanadeSidecar::renewLease(qint64 absoluteDeadlineMs)
{
    // Renewal is only meaningful AFTER the single authorization, and only with
    // a strictly greater absolute deadline (the peer's gate rejects repeats).
    if (m_worker == nullptr || !m_authorized || m_state != State::Ready) {
        return;
    }
    if (absoluteDeadlineMs <= m_lastDeadlineMs) {
        return;
    }
    m_lastDeadlineMs = absoluteDeadlineMs;
    m_worker->requestAuthorize(absoluteDeadlineMs, /*renew=*/true);
}

void KanadeSidecar::stopSidecar()
{
    // The worker notices within one poll interval and closes the ABI handle.
    // Only the destructor joins the worker synchronously.
    if (m_worker == nullptr) {
        if (m_state != State::Idle && m_state != State::Stopped && m_state != State::Failed) {
            setState(State::Stopped);
            Q_EMIT stopped();
        }
        return;
    }
    setState(State::Stopping);
    m_worker->requestStop();
}

void KanadeSidecar::setState(State state)
{
    if (m_state == state) {
        return;
    }
    m_state = state;
    Q_EMIT stateChanged(state);
}

void KanadeSidecar::fail(SidecarFault fault, const QString& reason)
{
    if (m_fault == SidecarFault::None) {
        m_fault = fault;
    }
    setState(State::Failed);
    Q_EMIT faulted(fault, reason.isEmpty() ? sidecarFaultReason(fault) : reason);
}

} // namespace Kanade

#include "kanadesidecar.moc"
