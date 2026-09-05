#pragma once

#include <fltKernel.h>
#include "edr_protocol.h"

NTSTATUS EdrResponseInitialize(VOID);
VOID EdrResponseCleanup(VOID);
NTSTATUS HandleEdrSetIsolationIrp(_In_ PIRP Irp);
NTSTATUS HandleEdrQueryIsolationIrp(_In_ PIRP Irp);
NTSTATUS HandleEdrSetProcessContainmentIrp(_In_ PIRP Irp);
NTSTATUS HandleEdrQueryProcessContainmentIrp(_In_ PIRP Irp);

BOOLEAN EdrContainmentShouldBlockFileMutation(_In_ ULONG ProcessId);

BOOLEAN EdrIsolationShouldBlockV4(
    _In_ UCHAR Protocol,
    _In_ USHORT RemotePort,
    _In_ ULONG RemoteAddress,
    _In_ ULONG ProcessId);

BOOLEAN EdrIsolationShouldBlockV6(
    _In_ UCHAR Protocol,
    _In_ USHORT RemotePort,
    _In_reads_(16) const UCHAR* RemoteAddress,
    _In_ ULONG ProcessId);

VOID EdrIsolationPublishBlockedV4(_In_ ULONG ProcessId, _In_ UCHAR Protocol, _In_ USHORT RemotePort, _In_ ULONG RemoteAddress);
VOID EdrIsolationPublishBlockedV6(_In_ ULONG ProcessId, _In_ UCHAR Protocol, _In_ USHORT RemotePort, _In_reads_(16) const UCHAR* RemoteAddress);
