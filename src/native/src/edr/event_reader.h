/*
 * event_reader.h - N-API bridge for the EDR V2 event transport.
 */

#pragma once

#include <napi.h>

Napi::Object InitEdrEventReaderAddon(Napi::Env env, Napi::Object exports);

