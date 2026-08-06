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
#include <algorithm>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace {

constexpr size_t kMaxItems = 4096;
constexpr size_t kMaxText = 1024;

struct TaskItem {
    std::wstring id, action, author, principal, trigger, xmlHash;
    bool hidden = false;
};
struct WmiItem { std::wstring id, filterId, consumerId, bindingId; };
struct AccountItem {
    std::wstring id, name, authenticationPackagesHash;
    bool enabled = false, administrator = false, remoteDesktopUser = false;
};
template <typename T> struct Section {
    std::string state = "degraded";
    std::string details;
    std::vector<T> items;
};
struct Snapshot {
    Section<TaskItem> tasks;
    Section<WmiItem> wmi;
    Section<AccountItem> accounts;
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
        status = AppendWmiQuery(services, L"SELECT __RELPATH FROM __EventFilter", 0, section);
    }
    if (SUCCEEDED(status)) {
        status = AppendWmiQuery(services, L"SELECT __RELPATH FROM __EventConsumer", 1, section);
    }
    if (SUCCEEDED(status)) {
        status = AppendWmiQuery(services,
            L"SELECT __RELPATH,Filter,Consumer FROM __FilterToConsumerBinding", 2, section);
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

void Capture(Snapshot& snapshot) {
    const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool uninitialize = com == S_OK || com == S_FALSE;
    CaptureTasks(snapshot.tasks);
    CaptureWmi(snapshot.wmi);
    CaptureAccounts(snapshot.accounts);
    if (uninitialize) CoUninitialize();
}

Napi::String JsString(Napi::Env env, const std::wstring& value) {
    return Napi::String::New(env, reinterpret_cast<const char16_t*>(value.data()), value.size());
}

template <typename T, typename Mapper>
Napi::Object JsSection(Napi::Env env, const Section<T>& section, Mapper mapper) {
    Napi::Object result = Napi::Object::New(env);
    result.Set("state", section.state);
    result.Set("details", section.details);
    Napi::Array items = Napi::Array::New(env, section.items.size());
    for (size_t index = 0; index < section.items.size(); ++index) items.Set(index, mapper(section.items[index]));
    result.Set("items", items);
    return result;
}

class SnapshotWorker final : public Napi::AsyncWorker {
public:
    explicit SnapshotWorker(Napi::Env env) : Napi::AsyncWorker(env), deferred_(Napi::Promise::Deferred::New(env)) {}
    Napi::Promise Promise() const { return deferred_.Promise(); }
    void Execute() override { Capture(snapshot_); }
    void OnOK() override {
        Napi::Env env = Env();
        Napi::Object result = Napi::Object::New(env);
        result.Set("tasks", JsSection(env, snapshot_.tasks, [env](const TaskItem& item) {
            Napi::Object value = Napi::Object::New(env);
            value.Set("id", JsString(env, item.id)); value.Set("action", JsString(env, item.action));
            value.Set("author", JsString(env, item.author)); value.Set("principal", JsString(env, item.principal));
            value.Set("trigger", JsString(env, item.trigger)); value.Set("hidden", item.hidden);
            value.Set("xmlHash", JsString(env, item.xmlHash)); return value;
        }));
        result.Set("wmi", JsSection(env, snapshot_.wmi, [env](const WmiItem& item) {
            Napi::Object value = Napi::Object::New(env);
            value.Set("id", JsString(env, item.id)); value.Set("filterId", JsString(env, item.filterId));
            value.Set("consumerId", JsString(env, item.consumerId)); value.Set("bindingId", JsString(env, item.bindingId)); return value;
        }));
        result.Set("accounts", JsSection(env, snapshot_.accounts, [env](const AccountItem& item) {
            Napi::Object value = Napi::Object::New(env);
            value.Set("id", JsString(env, item.id)); value.Set("name", JsString(env, item.name));
            value.Set("enabled", item.enabled); value.Set("administrator", item.administrator);
            value.Set("remoteDesktopUser", item.remoteDesktopUser);
            value.Set("authenticationPackagesHash", JsString(env, item.authenticationPackagesHash)); return value;
        }));
        deferred_.Resolve(result);
    }
    void OnError(const Napi::Error& error) override { deferred_.Reject(error.Value()); }
private:
    Snapshot snapshot_;
    Napi::Promise::Deferred deferred_;
};

Napi::Value CaptureSnapshot(const Napi::CallbackInfo& info) {
    auto* worker = new SnapshotWorker(info.Env());
    Napi::Promise promise = worker->Promise();
    worker->Queue();
    return promise;
}

} // namespace

Napi::Object InitEdrLocalSensorAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("captureSnapshot", Napi::Function::New(env, CaptureSnapshot));
    return exports;
}
