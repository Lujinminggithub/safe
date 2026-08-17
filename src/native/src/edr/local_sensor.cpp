/*
 * local_sensor.cpp - Bounded asynchronous Windows persistence inventory.
 */

#include "local_sensor.h"

#include <windows.h>
#include <taskschd.h>
#include <wbemidl.h>
#include <lm.h>
#include <sddl.h>
#include <wincrypt.h>
#include <winevt.h>
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wevtapi.lib")

namespace {

constexpr size_t kMaxItems = 4096;
constexpr size_t kMaxPersistenceItems = 65536;
constexpr size_t kMaxPersistenceItemsPerFamily = 32768;
constexpr size_t kMaxText = 1024;
thread_local bool gIncludeRecoveryBlobs = true;
thread_local size_t gRecoveryBlobBytes = 0;
constexpr size_t kMaxRecoveryBlobBytes = 32 * 1024 * 1024;

struct TaskItem {
    std::wstring id, action, author, principal, trigger, xmlHash;
    bool hidden = false;
};
struct WmiItem { std::wstring id, filterId, consumerId, bindingId, query; };
struct Attribution {
    std::wstring targetId, operation, provider, eventRecordId, actorUserSid;
    ULONGLONG eventTimestampMs = 0, actorCreateTimeMs = 0;
    DWORD actorProcessId = 0;
};
struct AccountItem {
    std::wstring id, name, authenticationPackagesHash;
    bool enabled = false, administrator = false, remoteDesktopUser = false;
};
struct PersistenceItem {
    std::wstring id, family, digest, aclDigest, originalType;
    std::vector<BYTE> recoveryBlob;
};
template <typename T> struct Section {
    std::string state = "degraded";
    std::string details;
    std::vector<T> items;
    std::vector<Attribution> attributions;
    std::map<std::wstring, size_t> familyCounts;
    bool truncated = false;
};
struct Snapshot {
    Section<TaskItem> tasks;
    Section<WmiItem> wmi;
    Section<AccountItem> accounts;
    Section<PersistenceItem> persistence;
};

template <typename T> void Release(T*& value) {
    if (value) value->Release();
    value = nullptr;
}

std::wstring Bounded(const wchar_t* value, size_t length = SIZE_MAX) {
    if (!value) return {};
    const size_t actual = std::min({length, wcslen(value), kMaxText});
    return std::wstring(value, actual);
}

std::wstring TakeBstr(BSTR value) {
    if (!value) return {};
    std::wstring result(value, std::min<size_t>(SysStringLen(value), kMaxText));
    SysFreeString(value);
    return result;
}

std::string HresultText(HRESULT value) {
    std::ostringstream stream;
    stream << "HRESULT=0x" << std::hex << static_cast<unsigned long>(value);
    return stream.str();
}

std::wstring Sha256(const BYTE* bytes, DWORD size) {
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    BYTE digest[32] = {};
    DWORD digestSize = sizeof(digest);
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) ||
        !CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash) ||
        (size && !CryptHashData(hash, bytes, size, 0)) ||
        !CryptGetHashParam(hash, HP_HASHVAL, digest, &digestSize, 0)) {
        if (hash) CryptDestroyHash(hash);
        if (provider) CryptReleaseContext(provider, 0);
        return {};
    }
    CryptDestroyHash(hash);
    CryptReleaseContext(provider, 0);
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring result;
    result.reserve(64);
    for (BYTE value : digest) {
        result.push_back(hex[value >> 4]);
        result.push_back(hex[value & 0x0f]);
    }
    return result;
}

std::wstring Sha256(const std::wstring& value) {
    return Sha256(reinterpret_cast<const BYTE*>(value.data()),
        static_cast<DWORD>(std::min<size_t>(value.size() * sizeof(wchar_t), MAXDWORD)));
}

void AppendU32(std::vector<BYTE>& output, DWORD value) {
    const BYTE* bytes = reinterpret_cast<const BYTE*>(&value);
    output.insert(output.end(), bytes, bytes + sizeof(value));
}

void AppendField(std::vector<BYTE>& output, const void* data, DWORD bytes) {
    AppendU32(output, bytes);
    const BYTE* value = static_cast<const BYTE*>(data);
    if (bytes) output.insert(output.end(), value, value + bytes);
}

bool ProtectLocalMachine(const std::vector<BYTE>& clear, std::vector<BYTE>& protectedValue) {
    DATA_BLOB input{static_cast<DWORD>(clear.size()), const_cast<BYTE*>(clear.data())}, output{};
    if (!CryptProtectData(&input, L"PersonalSafer EDR persistence recovery", nullptr, nullptr, nullptr,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &output)) return false;
    protectedValue.assign(output.pbData, output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return true;
}

std::vector<BYTE> RegistryRecoveryBlob(HKEY key, const std::wstring& path,
    const std::vector<std::wstring>& names, std::wstring& aclDigest) {
    std::vector<BYTE> clear;
    AppendU32(clear, 0x42525350); // PSRB
    AppendU32(clear, 1);
    AppendField(clear, path.data(), static_cast<DWORD>(path.size() * sizeof(wchar_t)));
    AppendU32(clear, static_cast<DWORD>(names.size()));
    for (const std::wstring& name : names) {
        DWORD type = 0, bytes = 0;
        const wchar_t* valueName = name.empty() ? nullptr : name.c_str();
        LSTATUS status = RegQueryValueExW(key, valueName, nullptr, &type, nullptr, &bytes);
        std::vector<BYTE> data;
        if (status == ERROR_SUCCESS && bytes <= 64 * 1024) {
            data.resize(bytes);
            if (bytes && RegQueryValueExW(key, valueName, nullptr, &type, data.data(), &bytes) != ERROR_SUCCESS) {
                type = MAXDWORD; data.clear();
            }
        } else {
            type = MAXDWORD;
        }
        AppendField(clear, name.data(), static_cast<DWORD>(name.size() * sizeof(wchar_t)));
        AppendU32(clear, type);
        AppendField(clear, data.data(), static_cast<DWORD>(data.size()));
    }
    DWORD securityBytes = 0;
    const SECURITY_INFORMATION securityInformation = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    RegGetKeySecurity(key, securityInformation, nullptr, &securityBytes);
    std::vector<BYTE> security(securityBytes);
    if (!securityBytes || RegGetKeySecurity(key, securityInformation,
            reinterpret_cast<PSECURITY_DESCRIPTOR>(security.data()), &securityBytes) != ERROR_SUCCESS) security.clear();
    AppendField(clear, security.data(), static_cast<DWORD>(security.size()));
    aclDigest = Sha256(security.data(), static_cast<DWORD>(security.size()));
    if (!gIncludeRecoveryBlobs) {
        SecureZeroMemory(clear.data(), clear.size());
        return {};
    }
    std::vector<BYTE> protectedValue;
    if (!ProtectLocalMachine(clear, protectedValue)) return {};
    if (gRecoveryBlobBytes + protectedValue.size() > kMaxRecoveryBlobBytes) {
        SecureZeroMemory(clear.data(), clear.size());
        SecureZeroMemory(protectedValue.data(), protectedValue.size());
        return {};
    }
    gRecoveryBlobBytes += protectedValue.size();
    SecureZeroMemory(clear.data(), clear.size());
    return protectedValue;
}

std::wstring RegistryValue(HKEY key, const wchar_t* name) {
    DWORD type = 0, bytes = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS || bytes > 64 * 1024) return {};
    std::vector<BYTE> data(bytes + sizeof(wchar_t), 0);
    if (RegQueryValueExW(key, name, nullptr, &type, data.data(), &bytes) != ERROR_SUCCESS) return {};
    std::wstring value = std::to_wstring(type) + L":";
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    for (DWORD index = 0; index < bytes; ++index) {
        value.push_back(hex[data[index] >> 4]); value.push_back(hex[data[index] & 0x0f]);
    }
    return value;
}

void AppendPersistence(Section<PersistenceItem>& section, const std::wstring& family,
    const std::wstring& id, const std::wstring& canonical, std::vector<BYTE> recoveryBlob = {},
    std::wstring aclDigest = {}, std::wstring originalType = L"registry") {
    if (id.empty()) return;
    size_t& familyCount = section.familyCounts[family];
    if (section.items.size() >= kMaxPersistenceItems || familyCount >= kMaxPersistenceItemsPerFamily) {
        section.truncated = true;
        return;
    }
    const std::wstring digest = Sha256(canonical);
    if (!digest.empty()) {
        section.items.push_back({
            id.substr(0, kMaxText), family, digest, std::move(aclDigest), std::move(originalType), std::move(recoveryBlob)
        });
        ++familyCount;
    }
}

void EnumerateValues(HKEY root, const std::wstring& path, const std::wstring& family,
    const std::wstring& prefix, Section<PersistenceItem>& section) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return;
    for (DWORD index = 0; section.items.size() < kMaxPersistenceItems; ++index) {
        wchar_t name[1024] = {}; DWORD chars = ARRAYSIZE(name); DWORD type = 0, bytes = 0;
        const LSTATUS status = RegEnumValueW(key, index, name, &chars, nullptr, &type, nullptr, &bytes);
        if (status == ERROR_NO_MORE_ITEMS) break;
        if (status != ERROR_SUCCESS || bytes > 64 * 1024) continue;
        const std::wstring value = RegistryValue(key, chars ? name : nullptr);
        std::wstring aclDigest;
        auto recovery = RegistryRecoveryBlob(key, path, {std::wstring(name, chars)}, aclDigest);
        AppendPersistence(section, family, prefix + L":" + std::wstring(name, chars), path + L"|" + value,
            std::move(recovery), std::move(aclDigest));
    }
    RegCloseKey(key);
}

void EnumerateServices(Section<PersistenceItem>& section) {
    HKEY services = nullptr;
    const wchar_t* path = L"SYSTEM\\CurrentControlSet\\Services";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_ENUMERATE_SUB_KEYS, &services) != ERROR_SUCCESS) return;
    for (DWORD index = 0; section.items.size() < kMaxPersistenceItems; ++index) {
        wchar_t name[512] = {}; DWORD chars = ARRAYSIZE(name);
        const LSTATUS status = RegEnumKeyExW(services, index, name, &chars, nullptr, nullptr, nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) break;
        if (status != ERROR_SUCCESS) continue;
        HKEY key = nullptr;
        if (RegOpenKeyExW(services, name, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) continue;
        DWORD type = 0, bytes = sizeof(type), valueType = 0;
        RegQueryValueExW(key, L"Type", nullptr, &valueType, reinterpret_cast<BYTE*>(&type), &bytes);
        const std::wstring family = (type & (SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER)) ? L"driver" : L"service";
        const std::wstring canonical = RegistryValue(key, L"ImagePath") + L"|" + RegistryValue(key, L"Start") +
            L"|" + RegistryValue(key, L"Type") + L"|" + RegistryValue(key, L"ObjectName");
        std::wstring aclDigest;
        auto recovery = RegistryRecoveryBlob(key, std::wstring(path) + L"\\" + std::wstring(name, chars),
            {L"ImagePath", L"Start", L"Type", L"ObjectName"}, aclDigest);
        RegCloseKey(key);
        AppendPersistence(section, family, family + L":" + std::wstring(name, chars), canonical,
            std::move(recovery), std::move(aclDigest));
    }
    RegCloseKey(services);
}

void EnumerateCom(Section<PersistenceItem>& section) {
    const wchar_t* paths[] = {L"SOFTWARE\\Classes\\CLSID", L"SOFTWARE\\WOW6432Node\\Classes\\CLSID"};
    for (const wchar_t* path : paths) {
        HKEY clsids = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_ENUMERATE_SUB_KEYS, &clsids) != ERROR_SUCCESS) continue;
        for (DWORD index = 0; section.items.size() < kMaxPersistenceItems; ++index) {
            wchar_t name[128] = {}; DWORD chars = ARRAYSIZE(name);
            const LSTATUS status = RegEnumKeyExW(clsids, index, name, &chars, nullptr, nullptr, nullptr, nullptr);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) continue;
            const std::wstring base = std::wstring(path) + L"\\" + std::wstring(name, chars);
            HKEY key = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, (base + L"\\InprocServer32").c_str(), 0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
                const std::wstring canonical = RegistryValue(key, nullptr);
                std::wstring aclDigest;
                auto recovery = RegistryRecoveryBlob(key, base + L"\\InprocServer32", {L""}, aclDigest);
                RegCloseKey(key);
                AppendPersistence(section, L"com", L"com:" + std::wstring(name, chars) + L":inproc",
                    canonical, std::move(recovery), std::move(aclDigest));
            }
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, (base + L"\\LocalServer32").c_str(), 0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
                const std::wstring canonical = RegistryValue(key, nullptr);
                std::wstring aclDigest;
                auto recovery = RegistryRecoveryBlob(key, base + L"\\LocalServer32", {L""}, aclDigest);
                RegCloseKey(key);
                AppendPersistence(section, L"com", L"com:" + std::wstring(name, chars) + L":local",
                    canonical, std::move(recovery), std::move(aclDigest));
            }
        }
        RegCloseKey(clsids);
    }
}

void EnumerateOfficeAddins(Section<PersistenceItem>& section) {
    HKEY office = nullptr;
    const wchar_t* rootPath = L"SOFTWARE\\Microsoft\\Office";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, rootPath, 0, KEY_ENUMERATE_SUB_KEYS, &office) != ERROR_SUCCESS) return;
    for (DWORD index = 0; index < 256 && section.items.size() < kMaxPersistenceItems; ++index) {
        wchar_t product[256] = {}; DWORD chars = ARRAYSIZE(product);
        const LSTATUS status = RegEnumKeyExW(office, index, product, &chars, nullptr, nullptr, nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) break;
        if (status != ERROR_SUCCESS) continue;
        const std::wstring path = std::wstring(rootPath) + L"\\" + std::wstring(product, chars) + L"\\Addins";
        HKEY addins = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_ENUMERATE_SUB_KEYS, &addins) != ERROR_SUCCESS) continue;
        for (DWORD child = 0; child < 1024 && section.items.size() < kMaxPersistenceItems; ++child) {
            wchar_t name[512] = {}; DWORD nameChars = ARRAYSIZE(name);
            const LSTATUS childStatus = RegEnumKeyExW(addins, child, name, &nameChars, nullptr, nullptr, nullptr, nullptr);
            if (childStatus == ERROR_NO_MORE_ITEMS) break;
            if (childStatus != ERROR_SUCCESS) continue;
            HKEY key = nullptr;
            if (RegOpenKeyExW(addins, name, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) continue;
            const std::wstring canonical = RegistryValue(key, L"LoadBehavior") + L"|" + RegistryValue(key, L"Manifest") + L"|" + RegistryValue(key, L"FriendlyName");
            std::wstring aclDigest;
            auto recovery = RegistryRecoveryBlob(key, path + L"\\" + std::wstring(name, nameChars),
                {L"LoadBehavior", L"Manifest", L"FriendlyName"}, aclDigest);
            RegCloseKey(key);
            AppendPersistence(section, L"office_addin", L"office_addin:" + std::wstring(product, chars) + L":" + std::wstring(name, nameChars), canonical,
                std::move(recovery), std::move(aclDigest));
        }
        RegCloseKey(addins);
    }
    RegCloseKey(office);
}

void CapturePersistence(Section<PersistenceItem>& section) {
    for (const wchar_t* family : {L"service", L"driver", L"autorun", L"com", L"office_addin", L"browser_extension", L"firewall_rule"})
        AppendPersistence(section, family, std::wstring(family) + L":__family__", std::wstring(L"empty-family:") + family);
    EnumerateServices(section);
    EnumerateValues(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", L"autorun", L"autorun:hklm-run", section);
    EnumerateValues(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"autorun", L"autorun:hklm-runonce", section);
    EnumerateCom(section);
    EnumerateOfficeAddins(section);
    EnumerateValues(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist", L"browser_extension", L"browser_extension:chrome", section);
    EnumerateValues(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist", L"browser_extension", L"browser_extension:edge", section);
    EnumerateValues(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Mozilla\\Firefox\\Extensions\\Install", L"browser_extension", L"browser_extension:firefox", section);
    EnumerateValues(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", L"firewall_rule", L"firewall_rule", section);
    section.state = section.truncated ? "degraded" : "active";
    section.details = section.truncated
        ? "Persistence inventory exceeded a per-family or aggregate bound; baseline update refused"
        : "Bounded registry persistence inventory completed";
}

std::wstring VariantString(IWbemClassObject* object, const wchar_t* name) {
    VARIANT value;
    VariantInit(&value);
    std::wstring result;
    if (SUCCEEDED(object->Get(name, 0, &value, nullptr, nullptr)) && value.vt == VT_BSTR) {
        result = Bounded(value.bstrVal, SysStringLen(value.bstrVal));
    }
    VariantClear(&value);
    return result;
}

void ReadTask(IRegisteredTask* task, Section<TaskItem>& section) {
    if (!task || section.items.size() >= kMaxItems) return;
    TaskItem item;
    BSTR value = nullptr;
    if (SUCCEEDED(task->get_Path(&value))) item.id = TakeBstr(value);

    BSTR xml = nullptr;
    if (SUCCEEDED(task->get_Xml(&xml)) && xml) {
        const std::wstring text(xml, SysStringLen(xml));
        item.xmlHash = Sha256(text);
        SysFreeString(xml);
    }

    ITaskDefinition* definition = nullptr;
    if (SUCCEEDED(task->get_Definition(&definition)) && definition) {
        IRegistrationInfo* registration = nullptr;
        if (SUCCEEDED(definition->get_RegistrationInfo(&registration)) && registration) {
            value = nullptr;
            if (SUCCEEDED(registration->get_Author(&value))) item.author = TakeBstr(value);
            Release(registration);
        }
        IPrincipal* principal = nullptr;
        if (SUCCEEDED(definition->get_Principal(&principal)) && principal) {
            value = nullptr;
            if (SUCCEEDED(principal->get_UserId(&value))) item.principal = TakeBstr(value);
            Release(principal);
        }
        ITaskSettings* settings = nullptr;
        if (SUCCEEDED(definition->get_Settings(&settings)) && settings) {
            VARIANT_BOOL hidden = VARIANT_FALSE;
            if (SUCCEEDED(settings->get_Hidden(&hidden))) item.hidden = hidden == VARIANT_TRUE;
            Release(settings);
        }
        IActionCollection* actions = nullptr;
        if (SUCCEEDED(definition->get_Actions(&actions)) && actions) {
            LONG count = 0;
            actions->get_Count(&count);
            if (count > 0) {
                IAction* action = nullptr;
                if (SUCCEEDED(actions->get_Item(1, &action)) && action) {
                    TASK_ACTION_TYPE type = TASK_ACTION_EXEC;
                    action->get_Type(&type);
                    if (type == TASK_ACTION_EXEC) {
                        IExecAction* exec = nullptr;
                        if (SUCCEEDED(action->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(&exec))) && exec) {
                            value = nullptr;
                            if (SUCCEEDED(exec->get_Path(&value))) item.action = TakeBstr(value);
                            Release(exec);
                        }
                    } else {
                        item.action = L"action-type:" + std::to_wstring(static_cast<int>(type));
                    }
                    Release(action);
                }
            }
            Release(actions);
        }
        ITriggerCollection* triggers = nullptr;
        if (SUCCEEDED(definition->get_Triggers(&triggers)) && triggers) {
            LONG count = 0;
            triggers->get_Count(&count);
            std::wstring summary;
            for (LONG index = 1; index <= std::min<LONG>(count, 32); ++index) {
                ITrigger* trigger = nullptr;
                if (SUCCEEDED(triggers->get_Item(index, &trigger)) && trigger) {
                    TASK_TRIGGER_TYPE2 type = TASK_TRIGGER_EVENT;
                    trigger->get_Type(&type);
                    if (!summary.empty()) summary.push_back(L',');
                    summary.append(std::to_wstring(static_cast<int>(type)));
                    Release(trigger);
                }
            }
            item.trigger = summary;
            Release(triggers);
        }
        Release(definition);
    }
    if (!item.id.empty()) section.items.push_back(std::move(item));
}

void ReadTaskFolder(ITaskFolder* folder, Section<TaskItem>& section, unsigned depth) {
    if (!folder || depth > 16 || section.items.size() >= kMaxItems) return;
    IRegisteredTaskCollection* tasks = nullptr;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks)) && tasks) {
        LONG count = 0;
        tasks->get_Count(&count);
        for (LONG index = 1; index <= count && section.items.size() < kMaxItems; ++index) {
            VARIANT key;
            VariantInit(&key);
            key.vt = VT_I4;
            key.lVal = index;
            IRegisteredTask* task = nullptr;
            if (SUCCEEDED(tasks->get_Item(key, &task)) && task) {
                ReadTask(task, section);
                Release(task);
            }
        }
        Release(tasks);
    }
    ITaskFolderCollection* folders = nullptr;
    if (SUCCEEDED(folder->GetFolders(0, &folders)) && folders) {
        LONG count = 0;
        folders->get_Count(&count);
        for (LONG index = 1; index <= count && section.items.size() < kMaxItems; ++index) {
            VARIANT key;
            VariantInit(&key);
            key.vt = VT_I4;
            key.lVal = index;
            ITaskFolder* child = nullptr;
            if (SUCCEEDED(folders->get_Item(key, &child)) && child) {
                ReadTaskFolder(child, section, depth + 1);
                Release(child);
            }
        }
        Release(folders);
    }
}

void CaptureTasks(Section<TaskItem>& section) {
    ITaskService* service = nullptr;
    HRESULT status = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
        IID_ITaskService, reinterpret_cast<void**>(&service));
    if (FAILED(status)) { section.details = HresultText(status); return; }
    VARIANT empty;
    VariantInit(&empty);
    status = service->Connect(empty, empty, empty, empty);
    ITaskFolder* root = nullptr;
    if (SUCCEEDED(status)) {
        BSTR path = SysAllocString(L"\\");
        status = service->GetFolder(path, &root);
        SysFreeString(path);
    }
    if (SUCCEEDED(status) && root) {
        ReadTaskFolder(root, section, 0);
        section.state = "active";
        section.details = "Task Scheduler COM inventory completed";
    } else {
        section.details = HresultText(status);
    }
    Release(root);
    Release(service);
}

HRESULT AppendWmiQuery(
    IWbemServices* services,
    const wchar_t* queryText,
    int kind,
    Section<WmiItem>& section) {
    IEnumWbemClassObject* enumerator = nullptr;
    BSTR language = SysAllocString(L"WQL");
    BSTR query = SysAllocString(queryText);
    HRESULT status = services->ExecQuery(language, query,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumerator);
    SysFreeString(language);
    SysFreeString(query);
    if (FAILED(status)) return status;
    while (section.items.size() < kMaxItems) {
        IWbemClassObject* object = nullptr;
        ULONG returned = 0;
        const HRESULT next = enumerator->Next(5000, 1, &object, &returned);
        if (next == WBEM_S_FALSE || returned == 0) break;
        if (FAILED(next)) {
            Release(object);
            status = next;
            break;
        }
        const std::wstring relativePath = VariantString(object, L"__RELPATH");
        WmiItem item;
        if (kind == 0) {
            item.id = L"filter:" + relativePath;
            item.filterId = relativePath;
            item.query = VariantString(object, L"Query");
        } else if (kind == 1) {
            item.id = L"consumer:" + relativePath;
            item.consumerId = relativePath;
        } else {
            item.id = L"binding:" + relativePath;
            item.filterId = VariantString(object, L"Filter");
            item.consumerId = VariantString(object, L"Consumer");
            item.bindingId = relativePath;
        }
        if (!relativePath.empty()) section.items.push_back(std::move(item));
        Release(object);
    }
    Release(enumerator);
    return status;
}

void CaptureWmi(Section<WmiItem>& section) {
    IWbemLocator* locator = nullptr;
    IWbemServices* services = nullptr;
    HRESULT status = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_IWbemLocator, reinterpret_cast<void**>(&locator));
    if (FAILED(status)) { section.details = HresultText(status); return; }
    BSTR ns = SysAllocString(L"ROOT\\subscription");
    status = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(ns);
    if (SUCCEEDED(status)) status = CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
        nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (SUCCEEDED(status)) {
        status = AppendWmiQuery(services, L"SELECT __RELPATH,Query FROM __EventFilter", 0, section);
    }
    if (SUCCEEDED(status)) {
        status = AppendWmiQuery(services, L"SELECT __RELPATH FROM __EventConsumer", 1, section);
    }
    if (SUCCEEDED(status)) {
        status = AppendWmiQuery(services,
            L"SELECT __RELPATH,Filter,Consumer FROM __FilterToConsumerBinding", 2, section);
    }
    if (SUCCEEDED(status)) {
        for (WmiItem& binding : section.items) {
            if (binding.bindingId.empty()) continue;
            for (const WmiItem& filter : section.items) {
                if (!filter.filterId.empty() && filter.filterId == binding.filterId) {
                    binding.query = filter.query;
                    break;
                }
            }
        }
    }
    if (SUCCEEDED(status)) {
        section.state = "active";
        section.details = "WMI permanent subscription inventory completed";
    } else {
        section.details = HresultText(status);
    }
    Release(services);
    Release(locator);
}

std::wstring SidString(PSID sid) {
    LPWSTR value = nullptr;
    if (!sid || !ConvertSidToStringSidW(sid, &value)) return {};
    std::wstring result = Bounded(value);
    LocalFree(value);
    return result;
}

std::wstring WellKnownGroupName(WELL_KNOWN_SID_TYPE type) {
    BYTE sid[SECURITY_MAX_SID_SIZE] = {};
    DWORD sidSize = sizeof(sid);
    if (!CreateWellKnownSid(type, nullptr, sid, &sidSize)) return {};
    wchar_t name[256] = {}, domain[256] = {};
    DWORD nameSize = 256, domainSize = 256;
    SID_NAME_USE use;
    if (!LookupAccountSidW(nullptr, sid, name, &nameSize, domain, &domainSize, &use)) return {};
    return name;
}

std::set<std::wstring> GroupMembers(const std::wstring& groupName) {
    std::set<std::wstring> result;
    if (groupName.empty()) return result;
    DWORD_PTR resume = 0;
    do {
        LOCALGROUP_MEMBERS_INFO_0* buffer = nullptr;
        DWORD read = 0, total = 0;
        const NET_API_STATUS status = NetLocalGroupGetMembers(nullptr, groupName.c_str(), 0,
            reinterpret_cast<LPBYTE*>(&buffer), MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            if (buffer) NetApiBufferFree(buffer);
            break;
        }
        for (DWORD index = 0; index < read; ++index) result.insert(SidString(buffer[index].lgrmi0_sid));
        if (buffer) NetApiBufferFree(buffer);
        if (status != ERROR_MORE_DATA) break;
    } while (true);
    return result;
}

std::wstring AuthenticationPackagesHash() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return {};
    std::vector<BYTE> combined;
    for (const wchar_t* name : {L"Authentication Packages", L"Security Packages", L"Notification Packages"}) {
        DWORD size = 0, type = 0;
        if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS || size > 64 * 1024) continue;
        const size_t offset = combined.size();
        combined.resize(offset + size);
        if (RegQueryValueExW(key, name, nullptr, &type, combined.data() + offset, &size) != ERROR_SUCCESS) combined.resize(offset);
    }
    RegCloseKey(key);
    return Sha256(combined.data(), static_cast<DWORD>(combined.size()));
}

void CaptureAccounts(Section<AccountItem>& section) {
    const auto administrators = GroupMembers(WellKnownGroupName(WinBuiltinAdministratorsSid));
    const auto remoteDesktop = GroupMembers(WellKnownGroupName(WinBuiltinRemoteDesktopUsersSid));
    const std::wstring packagesHash = AuthenticationPackagesHash();
    DWORD resume = 0;
    NET_API_STATUS status;
    do {
        USER_INFO_0* buffer = nullptr;
        DWORD read = 0, total = 0;
        status = NetUserEnum(nullptr, 0, FILTER_NORMAL_ACCOUNT, reinterpret_cast<LPBYTE*>(&buffer),
            MAX_PREFERRED_LENGTH, &read, &total, &resume);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            if (buffer) NetApiBufferFree(buffer);
            section.details = "NetUserEnum=" + std::to_string(status);
            return;
        }
        for (DWORD index = 0; index < read && section.items.size() < kMaxItems; ++index) {
            USER_INFO_23* details = nullptr;
            if (NetUserGetInfo(nullptr, buffer[index].usri0_name, 23,
                    reinterpret_cast<LPBYTE*>(&details)) != NERR_Success || !details) {
                if (details) NetApiBufferFree(details);
                continue;
            }
            AccountItem item;
            item.id = SidString(details->usri23_user_sid);
            item.name = Bounded(details->usri23_name);
            item.enabled = (details->usri23_flags & UF_ACCOUNTDISABLE) == 0;
            item.administrator = administrators.count(item.id) != 0;
            item.remoteDesktopUser = remoteDesktop.count(item.id) != 0;
            item.authenticationPackagesHash = packagesHash;
            if (!item.id.empty()) section.items.push_back(std::move(item));
            NetApiBufferFree(details);
        }
        if (buffer) NetApiBufferFree(buffer);
    } while (status == ERROR_MORE_DATA && section.items.size() < kMaxItems);
    section.state = "active";
    section.details = "NetAPI account and local group inventory completed";
}

ULONGLONG SystemTimeUnixMs(const SYSTEMTIME* value) {
    if (!value) return 0;
    FILETIME fileTime = {};
    if (!SystemTimeToFileTime(value, &fileTime)) return 0;
    ULARGE_INTEGER ticks = {};
    ticks.LowPart = fileTime.dwLowDateTime;
    ticks.HighPart = fileTime.dwHighDateTime;
    constexpr ULONGLONG epoch = 116444736000000000ULL;
    return ticks.QuadPart > epoch ? (ticks.QuadPart - epoch) / 10000ULL : 0;
}

ULONGLONG ProcessCreateTimeMs(DWORD processId) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) return 0;
    FILETIME created = {}, exited = {}, kernel = {}, user = {};
    const BOOL ok = GetProcessTimes(process, &created, &exited, &kernel, &user);
    CloseHandle(process);
    if (!ok) return 0;
    ULARGE_INTEGER ticks = {};
    ticks.LowPart = created.dwLowDateTime;
    ticks.HighPart = created.dwHighDateTime;
    constexpr ULONGLONG epoch = 116444736000000000ULL;
    return ticks.QuadPart > epoch ? (ticks.QuadPart - epoch) / 10000ULL : 0;
}

std::wstring EventString(const EVT_VARIANT& value) {
    return (value.Type & EVT_VARIANT_TYPE_MASK) == EvtVarTypeString && value.StringVal
        ? Bounded(value.StringVal) : std::wstring();
}

ULONGLONG EventUnsigned(const EVT_VARIANT& value) {
    switch (value.Type & EVT_VARIANT_TYPE_MASK) {
    case EvtVarTypeByte: return value.ByteVal;
    case EvtVarTypeUInt16: return value.UInt16Val;
    case EvtVarTypeUInt32: return value.UInt32Val;
    case EvtVarTypeUInt64: return value.UInt64Val;
    case EvtVarTypeString:
        if (value.StringVal) return _wcstoui64(value.StringVal, nullptr, 10);
        return 0;
    default: return 0;
    }
}

ULONGLONG EventTimeMs(const EVT_VARIANT& value) {
    const DWORD type = value.Type & EVT_VARIANT_TYPE_MASK;
    if (type == EvtVarTypeSysTime) return SystemTimeUnixMs(value.SysTimeVal);
    if (type == EvtVarTypeFileTime) {
        constexpr ULONGLONG epoch = 116444736000000000ULL;
        return value.FileTimeVal > epoch ? (value.FileTimeVal - epoch) / 10000ULL : 0;
    }
    return 0;
}

void CaptureAttributions(
    const wchar_t* channel,
    const wchar_t* queryText,
    const std::vector<const wchar_t*>& paths,
    const wchar_t* provider,
    Section<TaskItem>* tasks,
    Section<WmiItem>* wmi) {
    std::vector<LPCWSTR> renderPaths(paths.begin(), paths.end());
    EVT_HANDLE context = EvtCreateRenderContext(static_cast<DWORD>(renderPaths.size()),
        renderPaths.data(), EvtRenderContextValues);
    EVT_HANDLE query = EvtQuery(nullptr, channel, queryText,
        EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!context || !query) {
        if (query) EvtClose(query);
        if (context) EvtClose(context);
        return;
    }
    DWORD consumed = 0;
    while (consumed < 128) {
        EVT_HANDLE events[16] = {};
        DWORD returned = 0;
        if (!EvtNext(query, 16, events, 0, 0, &returned)) break;
        for (DWORD index = 0; index < returned && consumed < 128; ++index, ++consumed) {
            DWORD bytes = 0, properties = 0;
            EvtRender(context, events[index], EvtRenderEventValues, 0, nullptr, &bytes, &properties);
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes > 64 * 1024) {
                EvtClose(events[index]);
                continue;
            }
            std::vector<BYTE> storage(bytes);
            if (!EvtRender(context, events[index], EvtRenderEventValues, bytes, storage.data(), &bytes, &properties) ||
                properties < paths.size()) {
                EvtClose(events[index]);
                continue;
            }
            auto* values = reinterpret_cast<EVT_VARIANT*>(storage.data());
            const ULONGLONG eventId = EventUnsigned(values[0]);
            Attribution attribution;
            attribution.eventRecordId = std::to_wstring(EventUnsigned(values[1]));
            attribution.eventTimestampMs = EventTimeMs(values[2]);
            attribution.targetId = EventString(values[3]);
            attribution.actorProcessId = static_cast<DWORD>(EventUnsigned(values[4]));
            attribution.actorUserSid = EventString(values[5]);
            attribution.actorCreateTimeMs = ProcessCreateTimeMs(attribution.actorProcessId);
            attribution.provider = provider;
            if (tasks) attribution.operation = eventId == 4698 ? L"created" : eventId == 4699 ? L"removed" : L"changed";
            else attribution.operation = L"created";
            if (!attribution.targetId.empty() && attribution.eventTimestampMs && attribution.actorProcessId) {
                if (tasks && tasks->attributions.size() < kMaxItems) tasks->attributions.push_back(std::move(attribution));
                if (wmi && wmi->attributions.size() < kMaxItems) {
                    Attribution changed = attribution;
                    changed.operation = L"changed";
                    wmi->attributions.push_back(std::move(attribution));
                    if (wmi->attributions.size() < kMaxItems) wmi->attributions.push_back(std::move(changed));
                }
            }
            EvtClose(events[index]);
        }
    }
    EvtClose(query);
    EvtClose(context);
}

void Capture(Snapshot& snapshot, bool includeRecoveryBlobs) {
    gIncludeRecoveryBlobs = includeRecoveryBlobs;
    gRecoveryBlobBytes = 0;
    const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool uninitialize = com == S_OK || com == S_FALSE;
    CaptureTasks(snapshot.tasks);
    CaptureWmi(snapshot.wmi);
    CaptureAccounts(snapshot.accounts);
    CapturePersistence(snapshot.persistence);
    CaptureAttributions(L"Security",
        L"*[System[(EventID=4698 or EventID=4699 or EventID=4702) and Version=1 and TimeCreated[timediff(@SystemTime) <= 120000]]]",
        {L"Event/System/EventID", L"Event/System/EventRecordID", L"Event/System/TimeCreated/@SystemTime",
         L"Event/EventData/Data[@Name='TaskName']", L"Event/EventData/Data[@Name='ClientProcessId']",
         L"Event/EventData/Data[@Name='SubjectUserSid']"}, L"task_scheduler", &snapshot.tasks, nullptr);
    CaptureAttributions(L"Microsoft-Windows-WMI-Activity/Operational",
        L"*[System[(EventID=5860) and TimeCreated[timediff(@SystemTime) <= 120000]]]",
        {L"Event/System/EventID", L"Event/System/EventRecordID", L"Event/System/TimeCreated/@SystemTime",
         L"Event/EventData/Data[@Name='NotificationQuery']", L"Event/EventData/Data[@Name='ClientProcessID']",
         L"Event/EventData/Data[@Name='UserName']"}, L"wmi_activity", nullptr, &snapshot.wmi);
    if (uninitialize) CoUninitialize();
}

Napi::String JsString(Napi::Env env, const std::wstring& value) {
    return Napi::String::New(env, reinterpret_cast<const char16_t*>(value.data()), value.size());
}

std::string Base64(const std::vector<BYTE>& value) {
    if (value.empty()) return {};
    DWORD chars = 0;
    if (!CryptBinaryToStringA(value.data(), static_cast<DWORD>(value.size()),
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &chars)) return {};
    std::string output(chars, '\0');
    if (!CryptBinaryToStringA(value.data(), static_cast<DWORD>(value.size()),
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, output.data(), &chars)) return {};
    if (!output.empty() && output.back() == '\0') output.pop_back();
    return output;
}

template <typename T, typename Mapper>
Napi::Object JsSection(Napi::Env env, const Section<T>& section, Mapper mapper) {
    Napi::Object result = Napi::Object::New(env);
    result.Set("state", section.state);
    result.Set("details", section.details);
    Napi::Array items = Napi::Array::New(env, section.items.size());
    for (size_t index = 0; index < section.items.size(); ++index) items.Set(index, mapper(section.items[index]));
    result.Set("items", items);
    Napi::Array attributions = Napi::Array::New(env, section.attributions.size());
    for (size_t index = 0; index < section.attributions.size(); ++index) {
        const Attribution& item = section.attributions[index];
        Napi::Object value = Napi::Object::New(env);
        value.Set("targetId", JsString(env, item.targetId));
        value.Set("operation", JsString(env, item.operation));
        value.Set("provider", JsString(env, item.provider));
        value.Set("eventRecordId", JsString(env, item.eventRecordId));
        value.Set("eventTimestampMs", Napi::Number::New(env, static_cast<double>(item.eventTimestampMs)));
        value.Set("actorProcessId", Napi::Number::New(env, item.actorProcessId));
        value.Set("actorCreateTimeMs", Napi::Number::New(env, static_cast<double>(item.actorCreateTimeMs)));
        value.Set("actorUserSid", JsString(env, item.actorUserSid));
        attributions.Set(index, value);
    }
    result.Set("attributions", attributions);
    return result;
}

bool IncludeRecoveryBlobs(const Napi::CallbackInfo& info) {
    bool includeRecoveryBlobs = true;
    if (info.Length() > 0 && info[0].IsObject()) {
        Napi::Object options = info[0].As<Napi::Object>();
        if (options.Has("includeRecoveryBlobs")) {
            includeRecoveryBlobs = options.Get("includeRecoveryBlobs").ToBoolean();
        }
    }
    return includeRecoveryBlobs;
}

Napi::Object JsSnapshot(Napi::Env env, const Snapshot& snapshot) {
    Napi::Object result = Napi::Object::New(env);
    result.Set("tasks", JsSection(env, snapshot.tasks, [env](const TaskItem& item) {
        Napi::Object value = Napi::Object::New(env);
        value.Set("id", JsString(env, item.id)); value.Set("action", JsString(env, item.action));
        value.Set("author", JsString(env, item.author)); value.Set("principal", JsString(env, item.principal));
        value.Set("trigger", JsString(env, item.trigger)); value.Set("hidden", item.hidden);
        value.Set("xmlHash", JsString(env, item.xmlHash)); return value;
    }));
    result.Set("wmi", JsSection(env, snapshot.wmi, [env](const WmiItem& item) {
        Napi::Object value = Napi::Object::New(env);
        value.Set("id", JsString(env, item.id)); value.Set("filterId", JsString(env, item.filterId));
        value.Set("consumerId", JsString(env, item.consumerId)); value.Set("bindingId", JsString(env, item.bindingId));
        value.Set("query", JsString(env, item.query)); return value;
    }));
    result.Set("accounts", JsSection(env, snapshot.accounts, [env](const AccountItem& item) {
        Napi::Object value = Napi::Object::New(env);
        value.Set("id", JsString(env, item.id)); value.Set("name", JsString(env, item.name));
        value.Set("enabled", item.enabled); value.Set("administrator", item.administrator);
        value.Set("remoteDesktopUser", item.remoteDesktopUser);
        value.Set("authenticationPackagesHash", JsString(env, item.authenticationPackagesHash)); return value;
    }));
    result.Set("persistence", JsSection(env, snapshot.persistence, [env](const PersistenceItem& item) {
        Napi::Object value = Napi::Object::New(env);
        value.Set("id", JsString(env, item.id)); value.Set("family", JsString(env, item.family));
        value.Set("digest", JsString(env, item.digest));
        if (!item.recoveryBlob.empty()) value.Set("recoveryBlob", Base64(item.recoveryBlob));
        if (!item.aclDigest.empty()) value.Set("aclDigest", JsString(env, item.aclDigest));
        value.Set("originalType", JsString(env, item.originalType));
        return value;
    }));
    return result;
}

class SnapshotWorker final : public Napi::AsyncWorker {
public:
    SnapshotWorker(Napi::Env env, bool includeRecoveryBlobs)
        : Napi::AsyncWorker(env), deferred_(Napi::Promise::Deferred::New(env)), includeRecoveryBlobs_(includeRecoveryBlobs) {}
    Napi::Promise Promise() const { return deferred_.Promise(); }
    void Execute() override { Capture(snapshot_, includeRecoveryBlobs_); }
    void OnOK() override {
        deferred_.Resolve(JsSnapshot(Env(), snapshot_));
    }
    void OnError(const Napi::Error& error) override { deferred_.Reject(error.Value()); }
private:
    Snapshot snapshot_;
    Napi::Promise::Deferred deferred_;
    bool includeRecoveryBlobs_;
};

Napi::Value CaptureSnapshot(const Napi::CallbackInfo& info) {
    auto* worker = new SnapshotWorker(info.Env(), IncludeRecoveryBlobs(info));
    Napi::Promise promise = worker->Promise();
    worker->Queue();
    return promise;
}

Napi::Value CaptureSnapshotSync(const Napi::CallbackInfo& info) {
    Snapshot snapshot;
    Capture(snapshot, IncludeRecoveryBlobs(info));
    return JsSnapshot(info.Env(), snapshot);
}

Napi::Value SealBaselineKey(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsBuffer()) {
        Napi::TypeError::New(env, "EDR_BASELINE_KEY_BUFFER_REQUIRED").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const auto input = info[0].As<Napi::Buffer<BYTE>>();
    DATA_BLOB clear{static_cast<DWORD>(input.Length()), input.Data()}, sealed{};
    if (!CryptProtectData(&clear, L"PersonalSafer EDR signed persistence baseline", nullptr, nullptr, nullptr,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &sealed)) {
        Napi::Error::New(env, "EDR_BASELINE_KEY_SEAL_FAILED:" + std::to_string(GetLastError())).ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Buffer<BYTE> result = Napi::Buffer<BYTE>::Copy(env, sealed.pbData, sealed.cbData);
    SecureZeroMemory(sealed.pbData, sealed.cbData);
    LocalFree(sealed.pbData);
    return result;
}

Napi::Value UnsealBaselineKey(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsBuffer()) {
        Napi::TypeError::New(env, "EDR_BASELINE_BLOB_BUFFER_REQUIRED").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const auto input = info[0].As<Napi::Buffer<BYTE>>();
    DATA_BLOB sealed{static_cast<DWORD>(input.Length()), input.Data()}, clear{};
    if (!CryptUnprotectData(&sealed, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &clear)) {
        Napi::Error::New(env, "EDR_BASELINE_KEY_UNSEAL_FAILED:" + std::to_string(GetLastError())).ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Buffer<BYTE> result = Napi::Buffer<BYTE>::Copy(env, clear.pbData, clear.cbData);
    SecureZeroMemory(clear.pbData, clear.cbData);
    LocalFree(clear.pbData);
    return result;
}

} // namespace

Napi::Object InitEdrLocalSensorAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("captureSnapshot", Napi::Function::New(env, CaptureSnapshot));
    exports.Set("captureSnapshotSync", Napi::Function::New(env, CaptureSnapshotSync));
    exports.Set("sealBaselineKey", Napi::Function::New(env, SealBaselineKey));
    exports.Set("unsealBaselineKey", Napi::Function::New(env, UnsealBaselineKey));
    return exports;
}
