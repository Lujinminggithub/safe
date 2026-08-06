/*
 * image_sensor.h - EDR image and driver load sensor.
 */

#pragma once

#include <fltKernel.h>

NTSTATUS
ImageSensorInitialize(VOID);

VOID
ImageSensorCleanup(VOID);

VOID
ImageSensorEmitBlockedLoad(
    _In_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId
    );
