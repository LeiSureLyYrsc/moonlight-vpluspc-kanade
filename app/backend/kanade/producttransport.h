#pragma once

#include <QtGlobal>
#if defined(Q_OS_WIN) && !defined(KANADE_CONTROL_PLANE_TEST_ONLY)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#endif
#include <QHostAddress>
#include <QNetworkInterface>
#ifdef KANADE_EMBEDDED_TRANSPORT
#include <kanade_transport.h>
static_assert(KANADE_TRANSPORT_ABI == 1u && KANADE_TRANSPORT_MAX_FRAME == 8192u,
              "Moonlight uses the Kanade ABI v1 message contract");
#endif

namespace Kanade {
#define KANADE_STRINGIFY_VALUE(x) #x
#define KANADE_STRINGIFY(x) KANADE_STRINGIFY_VALUE(x)
inline QString embeddedTransportIdentity()
{
#if defined(KANADE_EMBEDDED_TRANSPORT) && !defined(KANADE_CONTROL_PLANE_TEST_ONLY)
    return QString::fromLatin1("kanade-transport/abi-1/" KANADE_STRINGIFY(KANADE_TRANSPORT_REVISION));
#else
    return {};
#endif
}
inline bool embeddedTransportAvailable()
{
#if defined(KANADE_EMBEDDED_TRANSPORT) && !defined(KANADE_CONTROL_PLANE_TEST_ONLY)
    return kanade_transport_abi() == KANADE_TRANSPORT_ABI;
#else
    return false;
#endif
}

inline QString embeddedTransportBlocker()
{
    if (embeddedTransportAvailable()) {
        return {};
    }
    return embeddedTransportIdentity().isEmpty() ? QStringLiteral("transport_unavailable")
                                                  : QStringLiteral("transport_abi_mismatch");
}

inline quint32 privateTransportIPv4(const QString& text)
{
    const QHostAddress address(text);
    if (address.protocol() != QAbstractSocket::IPv4Protocol || address.toString() != text)
        return 0;
    const quint32 ip = address.toIPv4Address();
    // Also reject the network and broadcast endpoints of the allowed blocks.
    for (quint32 mask : {0xff000000u, 0xfff00000u, 0xffff0000u, 0xffc00000u}) {
        if ((ip & ~mask) == 0 || (ip & ~mask) == ~mask)
            return 0;
    }
    if ((ip & 0xff000000u) == 0x0a000000u || (ip & 0xfff00000u) == 0xac100000u ||
        (ip & 0xffff0000u) == 0xc0a80000u || (ip & 0xffc00000u) == 0x64400000u)
        return ip;
    return 0;
}

inline QString routedTransportSource(quint32 peer)
{
#if defined(Q_OS_WIN) && !defined(KANADE_CONTROL_PLANE_TEST_ONLY)
    SOCKADDR_INET destination = {}, source = {};
    destination.Ipv4.sin_family = AF_INET;
    destination.Ipv4.sin_addr.s_addr = htonl(peer);
    MIB_IPFORWARD_ROW2 route = {};
    if (GetBestRoute2(nullptr, 0, nullptr, &destination, 0, &route, &source) == NO_ERROR &&
        source.si_family == AF_INET) {
        const QString result = QHostAddress(ntohl(source.Ipv4.sin_addr.s_addr)).toString();
        const auto entries = QNetworkInterface::interfaceFromIndex(int(route.InterfaceIndex)).addressEntries();
        for (const auto& entry : entries) {
            if (entry.ip().toString() == result && entry.broadcast().toIPv4Address() == peer)
                return {};
        }
        if (privateTransportIPv4(result) && privateTransportIPv4(result) != peer)
            return result;
    }
#else
    Q_UNUSED(peer);
#endif
    return {};
}
} // namespace Kanade
