#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <wchar.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define PROXY_TEXT_MAX 512
#define PROXY_HOST_MAX 256
#define PROXY_AUTH_MAX 256
#define SOCKET_TRACK_MAX 512
#define DNS_MAP_MAX 512
#define CONNECT_RESPONSE_MAX 1024
#define TUNNEL_TIMEOUT_MS 10000
#define HOOK_PATH_MAX 4096
#define HOOK_CONFIG_NAME L"discord-proxy-hook.ini"
#define HOOK_OWNER_NAME L"discord-proxy-hook.owner"
#define HOOK_LOG_NAME L"discord-proxy-hook.log"
#define HOOK_STATUS_PREFIX L"discord-proxy-hook."
#define HOOK_BINARY_MARKER "discord-proxy-hook:binary:v1"
#define HOOK_STARTUP_TIMEOUT_MS 12000ULL
#define HOOK_POLL_INTERVAL_MS 250UL

typedef enum proxy_kind {
    PROXY_KIND_NONE = 0,
    PROXY_KIND_HTTP,
    PROXY_KIND_SOCKS5
} proxy_kind_t;

typedef struct proxy_config {
    proxy_kind_t kind;
    char host[PROXY_HOST_MAX];
    unsigned short port;
    char username[PROXY_AUTH_MAX];
    char password[PROXY_AUTH_MAX];
    BOOL has_auth;
} proxy_config_t;

typedef enum tunnel_state {
    TUNNEL_NONE = 0,
    TUNNEL_PENDING,
    TUNNEL_CONNECTING,
    TUNNEL_READY,
    TUNNEL_FAILED
} tunnel_state_t;

typedef struct socket_item {
    SOCKET socket;
    struct sockaddr_storage target;
    char target_host[PROXY_HOST_MAX];
    BOOL has_target_host;
    tunnel_state_t state;
    ULONGLONG created_at;
} socket_item_t;

typedef struct dns_map_item {
    struct sockaddr_storage addr;
    char host[PROXY_HOST_MAX];
    ULONGLONG created_at;
} dns_map_item_t;

static wchar_t g_proxy[PROXY_TEXT_MAX] = {0};
static wchar_t g_run_id[128] = {0};
static volatile LONG g_has_proxy = 0;
static volatile LONG g_log_lock = 0;
static HINSTANCE g_module = NULL;
static SRWLOCK g_reconcile_lock = SRWLOCK_INIT;
static wchar_t g_module_path[HOOK_PATH_MAX] = {0};
static wchar_t g_module_dir[HOOK_PATH_MAX] = {0};
static wchar_t g_install_root[HOOK_PATH_MAX] = {0};
static const char g_binary_owner_marker[] = HOOK_BINARY_MARKER;
static proxy_config_t g_proxy_config;
static CRITICAL_SECTION g_socket_lock;
static BOOL g_socket_lock_ready = FALSE;
static socket_item_t g_socket_items[SOCKET_TRACK_MAX];
static dns_map_item_t g_dns_map[DNS_MAP_MAX];

static DWORD(WINAPI* g_real_get_environment_variable_w)(LPCWSTR, LPWSTR, DWORD) = GetEnvironmentVariableW;
static int (WSAAPI* g_real_connect)(SOCKET, const struct sockaddr*, int) = connect;
static int (WSAAPI* g_real_wsa_connect)(SOCKET, const struct sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS) = WSAConnect;
static int (WSAAPI* g_real_send)(SOCKET, const char*, int, int) = send;
static int (WSAAPI* g_real_recv)(SOCKET, char*, int, int) = recv;
static int (WSAAPI* g_real_wsa_send)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE) = WSASend;
static int (WSAAPI* g_real_getaddrinfo)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*) = getaddrinfo;
static int (WSAAPI* g_real_closesocket)(SOCKET) = closesocket;
static BOOL(WINAPI* g_real_create_process_w)(
    LPCWSTR,
    LPWSTR,
    LPSECURITY_ATTRIBUTES,
    LPSECURITY_ATTRIBUTES,
    BOOL,
    DWORD,
    LPVOID,
    LPCWSTR,
    LPSTARTUPINFOW,
    LPPROCESS_INFORMATION) = CreateProcessW;

#define PATCH_GET_ENVIRONMENT 0x00000001UL
#define PATCH_CONNECT 0x00000002UL
#define PATCH_WSA_CONNECT 0x00000004UL
#define PATCH_SEND 0x00000008UL
#define PATCH_WSA_SEND 0x00000010UL
#define PATCH_GETADDRINFO 0x00000020UL
#define PATCH_CLOSESOCKET 0x00000040UL
#define PATCH_CREATE_PROCESS 0x00000080UL
#define PATCH_CONNECT_ANY (PATCH_CONNECT | PATCH_WSA_CONNECT)
#define PATCH_SEND_ANY (PATCH_SEND | PATCH_WSA_SEND)

typedef enum patch_result {
    PATCH_RESULT_ALREADY_PATCHED = 0,
    PATCH_RESULT_PATCHED,
    PATCH_RESULT_FAILED
} patch_result_t;

typedef struct patch_report {
    DWORD seen;
    DWORD applied;
    DWORD failed;
    BOOL module_found;
} patch_report_t;

typedef enum hook_config_state {
    HOOK_CONFIG_EXPLICIT_DISABLED = 0,
    HOOK_CONFIG_ENABLED_VALID,
    HOOK_CONFIG_INVALID
} hook_config_state_t;

typedef enum hook_process_role {
    HOOK_PROCESS_ROLE_UNKNOWN = 0,
    HOOK_PROCESS_ROLE_UPDATER_HOST,
    HOOK_PROCESS_ROLE_AUXILIARY
} hook_process_role_t;

typedef enum hook_startup_state {
    HOOK_STARTUP_INVALID = -1,
    HOOK_STARTUP_BYPASS = 0,
    HOOK_STARTUP_CONFIGURED = 1
} hook_startup_state_t;

typedef enum hook_install_layout {
    HOOK_INSTALL_LAYOUT_INVALID = 0,
    HOOK_INSTALL_LAYOUT_VERSIONED,
    HOOK_INSTALL_LAYOUT_PORTABLE
} hook_install_layout_t;

typedef enum hook_child_hint {
    HOOK_CHILD_HINT_UNKNOWN = 0,
    HOOK_CHILD_HINT_DISCORD,
    HOOK_CHILD_HINT_OTHER
} hook_child_hint_t;

typedef enum hook_file_match {
    HOOK_FILE_MATCH_ERROR = -1,
    HOOK_FILE_MATCH_NO = 0,
    HOOK_FILE_MATCH_YES = 1
} hook_file_match_t;

typedef enum hook_target_dll_state {
    HOOK_TARGET_DLL_ERROR = -1,
    HOOK_TARGET_DLL_CURRENT = 0,
    HOOK_TARGET_DLL_REPLACE = 1
} hook_target_dll_state_t;

static hook_install_layout_t g_install_layout = HOOK_INSTALL_LAYOUT_INVALID;

static BOOL write_hook_status(LPCSTR state, const patch_report_t* report, DWORD error);

typedef struct import_patch {
    LPCSTR library;
    LPCSTR name;
    FARPROC original;
    FARPROC replacement;
    DWORD bit;
} import_patch_t;

int discord_proxy_hook_classify_command_line(LPCWSTR command_line) {
    LPWSTR* arguments;
    int argument_count = 0;
    hook_process_role_t role = HOOK_PROCESS_ROLE_UPDATER_HOST;

    if (command_line == NULL || command_line[0] == L'\0') {
        SetLastError(ERROR_INVALID_PARAMETER);
        return HOOK_PROCESS_ROLE_UNKNOWN;
    }

    arguments = CommandLineToArgvW(command_line, &argument_count);
    if (arguments == NULL) {
        return HOOK_PROCESS_ROLE_UNKNOWN;
    }

    for (int index = 1; index < argument_count; index++) {
        LPCWSTR argument = arguments[index];
        if ((_wcsnicmp(argument, L"--type=", 7) == 0 && argument[7] != L'\0') ||
            (lstrcmpiW(argument, L"--type") == 0 &&
             index + 1 < argument_count && arguments[index + 1][0] != L'\0')) {
            role = HOOK_PROCESS_ROLE_AUXILIARY;
            break;
        }
    }

    LocalFree(arguments);
    return role;
}

void discord_proxy_hook_runtime_anchor(void) {
}

static BOOL is_proxy_env_name(LPCWSTR name) {
    return name != NULL &&
        (lstrcmpiW(name, L"HTTP_PROXY") == 0 ||
         lstrcmpiW(name, L"HTTPS_PROXY") == 0 ||
         lstrcmpiW(name, L"ALL_PROXY") == 0);
}

static BOOL module_sibling_path(LPCWSTR file_name, LPWSTR output, DWORD output_len) {
    DWORD len;
    wchar_t* separator;
    size_t file_name_len;

    if (g_module == NULL || file_name == NULL || output == NULL || output_len == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    len = GetModuleFileNameW(g_module, output, output_len);
    if (len == 0 || len >= output_len) {
        if (len >= output_len) {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
        }
        return FALSE;
    }

    separator = wcsrchr(output, L'\\');
    if (separator == NULL) {
        separator = wcsrchr(output, L'/');
    }
    if (separator == NULL) {
        SetLastError(ERROR_BAD_PATHNAME);
        return FALSE;
    }

    file_name_len = wcslen(file_name);
    if ((size_t)(separator - output + 1) + file_name_len + 1 > output_len) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    separator[1] = L'\0';
    wcscat_s(output, output_len, file_name);
    return TRUE;
}

static DWORD WINAPI hook_get_environment_variable_w(LPCWSTR name, LPWSTR buffer, DWORD size) {
    DWORD proxy_len;

    if (!is_proxy_env_name(name) || InterlockedCompareExchange(&g_has_proxy, 0, 0) == 0) {
        return g_real_get_environment_variable_w(name, buffer, size);
    }

    proxy_len = (DWORD)lstrlenW(g_proxy);
    if (size == 0 || buffer == NULL) {
        return proxy_len + 1;
    }
    if (size <= proxy_len) {
        return proxy_len + 1;
    }

    CopyMemory(buffer, g_proxy, (proxy_len + 1) * sizeof(wchar_t));
    return proxy_len;
}

static void debug_log_a(const char* message) {
    HANDLE file;
    DWORD written;
    SYSTEMTIME time;
    char prefix[128];
    wchar_t log_path[HOOK_PATH_MAX];

    OutputDebugStringA("discord-proxy-hook: ");
    OutputDebugStringA(message);
    OutputDebugStringA("\n");

    while (InterlockedCompareExchange(&g_log_lock, 1, 0) != 0) {
        Sleep(1);
    }

    if (!module_sibling_path(HOOK_LOG_NAME, log_path, HOOK_PATH_MAX)) {
        InterlockedExchange(&g_log_lock, 0);
        return;
    }

    file = CreateFileW(
        log_path,
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);

    if (file != INVALID_HANDLE_VALUE) {
        GetLocalTime(&time);
        snprintf(
            prefix,
            sizeof(prefix),
            "[%04u-%02u-%02u %02u:%02u:%02u.%03u] ",
            time.wYear,
            time.wMonth,
            time.wDay,
            time.wHour,
            time.wMinute,
            time.wSecond,
            time.wMilliseconds);
        WriteFile(file, prefix, (DWORD)strlen(prefix), &written, NULL);
        WriteFile(file, message, (DWORD)strlen(message), &written, NULL);
        WriteFile(file, "\r\n", 2, &written, NULL);
        CloseHandle(file);
    }

    InterlockedExchange(&g_log_lock, 0);
}

static void debug_log_format(const char* format, ...) {
    char message[512];
    va_list args;

    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    message[sizeof(message) - 1] = '\0';
    debug_log_a(message);
}

static BOOL has_proxy_config(void) {
    return InterlockedCompareExchange(&g_has_proxy, 0, 0) != 0 &&
        g_proxy_config.kind != PROXY_KIND_NONE &&
        g_proxy_config.host[0] != '\0' &&
        g_proxy_config.port != 0;
}

static int to_hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return (char)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (char)(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return (char)(c - 'A' + 10);
    }
    return -1;
}

static void url_decode_copy(char* output, size_t output_len, const char* start, size_t input_len) {
    size_t read = 0;
    size_t written = 0;

    if (output_len == 0) {
        return;
    }

    while (read < input_len && written + 1 < output_len) {
        if (start[read] == '%' && read + 2 < input_len) {
            int hi = to_hex_value(start[read + 1]);
            int lo = to_hex_value(start[read + 2]);
            if (hi >= 0 && lo >= 0) {
                output[written++] = (char)((hi << 4) | lo);
                read += 3;
                continue;
            }
        }

        output[written++] = start[read] == '+' ? ' ' : start[read];
        read++;
    }

    output[written] = '\0';
}

static void copy_slice(char* output, size_t output_len, const char* start, size_t input_len) {
    size_t len;

    if (output_len == 0) {
        return;
    }

    len = input_len;
    if (len >= output_len) {
        len = output_len - 1;
    }
    CopyMemory(output, start, len);
    output[len] = '\0';
}

static BOOL parse_port(const char* text, unsigned short* port) {
    unsigned long value = 0;

    if (text == NULL || *text == '\0') {
        return FALSE;
    }

    while (*text != '\0') {
        if (!isdigit((unsigned char)*text)) {
            return FALSE;
        }
        value = value * 10 + (unsigned long)(*text - '0');
        if (value > 65535) {
            return FALSE;
        }
        text++;
    }

    if (value == 0) {
        return FALSE;
    }

    *port = (unsigned short)value;
    return TRUE;
}

static proxy_kind_t parse_proxy_scheme(const char* scheme, size_t len, unsigned short* default_port) {
    if ((len == 4 && _strnicmp(scheme, "http", len) == 0) ||
        (len == 5 && _strnicmp(scheme, "https", len) == 0)) {
        *default_port = 80;
        return PROXY_KIND_HTTP;
    }

    if ((len == 5 && _strnicmp(scheme, "socks", len) == 0) ||
        (len == 6 && _strnicmp(scheme, "socks5", len) == 0)) {
        *default_port = 1080;
        return PROXY_KIND_SOCKS5;
    }

    return PROXY_KIND_NONE;
}

static BOOL parse_proxy_url_a(const char* url, proxy_config_t* config) {
    const char* start = url;
    const char* end;
    const char* scheme_end;
    const char* authority_start;
    const char* authority_end;
    const char* at;
    char authority[PROXY_TEXT_MAX];
    const char* host_start;
    const char* host_end;
    const char* port_text = NULL;
    unsigned short default_port = 80;

    ZeroMemory(config, sizeof(*config));

    if (url == NULL) {
        return FALSE;
    }

    while (*start == ' ' || *start == '\t' || *start == '"') {
        start++;
    }

    end = start;
    while (*end != '\0' && *end != ' ' && *end != '\t' && *end != '"') {
        end++;
    }

    scheme_end = strstr(start, "://");
    if (scheme_end != NULL && scheme_end < end) {
        config->kind = parse_proxy_scheme(start, (size_t)(scheme_end - start), &default_port);
        authority_start = scheme_end + 3;
    } else {
        config->kind = PROXY_KIND_HTTP;
        authority_start = start;
    }

    if (config->kind == PROXY_KIND_NONE) {
        return FALSE;
    }

    authority_end = authority_start;
    while (authority_end < end && *authority_end != '/' && *authority_end != '?' && *authority_end != '#') {
        authority_end++;
    }
    if (authority_end <= authority_start || (size_t)(authority_end - authority_start) >= sizeof(authority)) {
        return FALSE;
    }

    copy_slice(authority, sizeof(authority), authority_start, (size_t)(authority_end - authority_start));

    at = strrchr(authority, '@');
    host_start = authority;
    if (at != NULL) {
        const char* colon = memchr(authority, ':', (size_t)(at - authority));
        if (colon != NULL) {
            url_decode_copy(config->username, sizeof(config->username), authority, (size_t)(colon - authority));
            url_decode_copy(config->password, sizeof(config->password), colon + 1, (size_t)(at - colon - 1));
            config->has_auth = TRUE;
        } else {
            url_decode_copy(config->username, sizeof(config->username), authority, (size_t)(at - authority));
        }
        host_start = at + 1;
    }

    if (*host_start == '[') {
        host_end = strchr(host_start, ']');
        if (host_end == NULL) {
            return FALSE;
        }
        copy_slice(config->host, sizeof(config->host), host_start + 1, (size_t)(host_end - host_start - 1));
        if (host_end[1] == ':') {
            port_text = host_end + 2;
        }
    } else {
        const char* first_colon = strchr(host_start, ':');
        const char* last_colon = strrchr(host_start, ':');
        if (first_colon != NULL && first_colon == last_colon) {
            host_end = first_colon;
            port_text = first_colon + 1;
        } else {
            host_end = host_start + strlen(host_start);
        }
        copy_slice(config->host, sizeof(config->host), host_start, (size_t)(host_end - host_start));
    }

    if (config->host[0] == '\0') {
        return FALSE;
    }

    config->port = default_port;
    if (port_text != NULL && !parse_port(port_text, &config->port)) {
        return FALSE;
    }

    return TRUE;
}

static BOOL parse_proxy_url_w(LPCWSTR proxy, proxy_config_t* config) {
    char utf8[PROXY_TEXT_MAX * 3];
    int len;

    if (proxy == NULL || proxy[0] == L'\0') {
        return FALSE;
    }

    len = WideCharToMultiByte(CP_UTF8, 0, proxy, -1, utf8, (int)sizeof(utf8), NULL, NULL);
    if (len <= 0 || len >= (int)sizeof(utf8)) {
        return FALSE;
    }

    return parse_proxy_url_a(utf8, config);
}

static BOOL ends_with_ignore_case(LPCWSTR value, LPCWSTR suffix) {
    int value_len;
    int suffix_len;

    if (value == NULL || suffix == NULL) {
        return FALSE;
    }

    value_len = lstrlenW(value);
    suffix_len = lstrlenW(suffix);
    if (value_len < suffix_len) {
        return FALSE;
    }

    return lstrcmpiW(value + value_len - suffix_len, suffix) == 0;
}

static BOOL module_is_updater_node(const MODULEENTRY32W* entry) {
    return entry != NULL &&
        (lstrcmpiW(entry->szModule, L"updater.node") == 0 ||
         ends_with_ignore_case(entry->szExePath, L"\\updater.node"));
}

static void set_proxy_environment(LPCWSTR proxy) {
    static const wchar_t* keys[] = {
        L"HTTP_PROXY",
        L"HTTPS_PROXY",
        L"ALL_PROXY",
    };

    for (int i = 0; i < (int)(sizeof(keys) / sizeof(keys[0])); i++) {
        SetEnvironmentVariableW(keys[i], proxy);
    }
}

static BOOL read_hook_profile_value(
    LPCWSTR config_path,
    LPCWSTR key,
    LPWSTR output,
    DWORD output_len) {
    DWORD len;

    if (config_path == NULL || key == NULL || output == NULL || output_len < 2) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    output[0] = L'\0';
    len = GetPrivateProfileStringW(L"Hook", key, L"", output, output_len, config_path);
    if (len == 0 || len >= output_len - 1) {
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }
    return TRUE;
}

static hook_config_state_t init_proxy_config(DWORD* error) {
    wchar_t config_path[HOOK_PATH_MAX];
    wchar_t schema[16];
    wchar_t enabled[16];
    DWORD attributes;
    BOOL run_id_valid;

    if (error == NULL) {
        return HOOK_CONFIG_INVALID;
    }

    *error = ERROR_INVALID_DATA;
    g_proxy[0] = L'\0';
    g_run_id[0] = L'\0';
    ZeroMemory(&g_proxy_config, sizeof(g_proxy_config));
    InterlockedExchange(&g_has_proxy, 0);

    if (!module_sibling_path(HOOK_CONFIG_NAME, config_path, HOOK_PATH_MAX)) {
        *error = GetLastError();
        return HOOK_CONFIG_INVALID;
    }

    attributes = GetFileAttributesW(config_path);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        *error = GetLastError();
        return HOOK_CONFIG_INVALID;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        *error = ERROR_INVALID_DATA;
        return HOOK_CONFIG_INVALID;
    }

    run_id_valid = read_hook_profile_value(
        config_path,
        L"RunId",
        g_run_id,
        (DWORD)(sizeof(g_run_id) / sizeof(g_run_id[0])));

    if (!read_hook_profile_value(config_path, L"Schema", schema, (DWORD)(sizeof(schema) / sizeof(schema[0]))) ||
        lstrcmpW(schema, L"1") != 0) {
        *error = ERROR_REVISION_MISMATCH;
        debug_log_a("hook config has no supported Schema value");
        return HOOK_CONFIG_INVALID;
    }
    if (!read_hook_profile_value(config_path, L"Enabled", enabled, (DWORD)(sizeof(enabled) / sizeof(enabled[0])))) {
        *error = ERROR_INVALID_DATA;
        debug_log_a("hook config has no valid Enabled value");
        return HOOK_CONFIG_INVALID;
    }
    if (lstrcmpW(enabled, L"0") == 0) {
        debug_log_a("hook explicitly disabled");
        return HOOK_CONFIG_EXPLICIT_DISABLED;
    }
    if (lstrcmpW(enabled, L"1") != 0) {
        *error = ERROR_INVALID_DATA;
        debug_log_a("hook config has an unsupported Enabled value");
        return HOOK_CONFIG_INVALID;
    }
    if (!run_id_valid) {
        g_run_id[0] = L'\0';
        *error = ERROR_INVALID_DATA;
        debug_log_a("enabled hook has no valid RunId value");
        return HOOK_CONFIG_INVALID;
    }

    if (!read_hook_profile_value(
            config_path,
            L"Proxy",
            g_proxy,
            (DWORD)(sizeof(g_proxy) / sizeof(g_proxy[0])))) {
        *error = ERROR_INVALID_DATA;
        debug_log_a("enabled hook has no valid Proxy value");
        return HOOK_CONFIG_INVALID;
    }

    if (!parse_proxy_url_w(g_proxy, &g_proxy_config)) {
        *error = ERROR_INVALID_DATA;
        debug_log_a("proxy config parse failed");
        return HOOK_CONFIG_INVALID;
    }

    InterlockedExchange(&g_has_proxy, 1);
    set_proxy_environment(g_proxy);
    debug_log_format(
        "proxy parsed kind=%d host=%s port=%u auth=%d",
        (int)g_proxy_config.kind,
        g_proxy_config.host,
        (unsigned int)g_proxy_config.port,
        (int)g_proxy_config.has_auth);
    *error = ERROR_SUCCESS;
    return HOOK_CONFIG_ENABLED_VALID;
}

int discord_proxy_hook_prepare_startup(LPCWSTR command_line, DWORD* error) {
    hook_process_role_t process_role;
    hook_config_state_t config_state;

    if (error == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return HOOK_STARTUP_INVALID;
    }
    *error = ERROR_SUCCESS;

    process_role = (hook_process_role_t)discord_proxy_hook_classify_command_line(command_line);
    if (process_role == HOOK_PROCESS_ROLE_AUXILIARY) {
        return HOOK_STARTUP_BYPASS;
    }
    if (process_role != HOOK_PROCESS_ROLE_UPDATER_HOST) {
        *error = GetLastError();
        if (*error == ERROR_SUCCESS) {
            *error = ERROR_INVALID_DATA;
        }
        return HOOK_STARTUP_INVALID;
    }

    config_state = init_proxy_config(error);
    if (config_state == HOOK_CONFIG_EXPLICIT_DISABLED) {
        return HOOK_STARTUP_BYPASS;
    }
    if (config_state == HOOK_CONFIG_INVALID) {
        return HOOK_STARTUP_INVALID;
    }
    return HOOK_STARTUP_CONFIGURED;
}

static BOOL wait_socket(SOCKET socket, BOOL writable, DWORD timeout_ms) {
    fd_set set;
    struct timeval timeout;
    int selected;

    FD_ZERO(&set);
    FD_SET(socket, &set);
    timeout.tv_sec = (long)(timeout_ms / 1000);
    timeout.tv_usec = (long)((timeout_ms % 1000) * 1000);

    if (writable) {
        selected = select(0, NULL, &set, NULL, &timeout);
    } else {
        selected = select(0, &set, NULL, NULL, &timeout);
    }

    return selected == 1;
}

static BOOL wait_connect_complete(SOCKET socket) {
    int error = 0;
    int error_len = sizeof(error);

    if (!wait_socket(socket, TRUE, TUNNEL_TIMEOUT_MS)) {
        WSASetLastError(WSAETIMEDOUT);
        return FALSE;
    }

    if (getsockopt(socket, SOL_SOCKET, SO_ERROR, (char*)&error, &error_len) != 0) {
        return FALSE;
    }
    if (error != 0) {
        WSASetLastError(error);
        return FALSE;
    }

    return TRUE;
}

static BOOL send_all(SOCKET socket, const char* buffer, int len) {
    int sent = 0;

    while (sent < len) {
        int ret;
        if (!wait_socket(socket, TRUE, TUNNEL_TIMEOUT_MS)) {
            WSASetLastError(WSAETIMEDOUT);
            return FALSE;
        }

        ret = g_real_send(socket, buffer + sent, len - sent, 0);
        if (ret == SOCKET_ERROR) {
            int error = WSAGetLastError();
            if (error == WSAEWOULDBLOCK || error == WSAEINPROGRESS) {
                continue;
            }
            WSASetLastError(error);
            return FALSE;
        }
        if (ret == 0) {
            WSASetLastError(WSAECONNRESET);
            return FALSE;
        }

        sent += ret;
    }

    return TRUE;
}

static BOOL recv_exact(SOCKET socket, char* buffer, int len) {
    int received = 0;

    while (received < len) {
        int ret;
        if (!wait_socket(socket, FALSE, TUNNEL_TIMEOUT_MS)) {
            WSASetLastError(WSAETIMEDOUT);
            return FALSE;
        }

        ret = g_real_recv(socket, buffer + received, len - received, 0);
        if (ret == SOCKET_ERROR) {
            int error = WSAGetLastError();
            if (error == WSAEWOULDBLOCK || error == WSAEINPROGRESS) {
                continue;
            }
            WSASetLastError(error);
            return FALSE;
        }
        if (ret == 0) {
            WSASetLastError(WSAECONNRESET);
            return FALSE;
        }

        received += ret;
    }

    return TRUE;
}

static BOOL read_http_connect_response(SOCKET socket) {
    char response[CONNECT_RESPONSE_MAX];
    int used = 0;

    ZeroMemory(response, sizeof(response));
    while (used + 1 < (int)sizeof(response)) {
        int ret;
        if (!wait_socket(socket, FALSE, TUNNEL_TIMEOUT_MS)) {
            WSASetLastError(WSAETIMEDOUT);
            return FALSE;
        }

        ret = g_real_recv(socket, response + used, 1, 0);
        if (ret == SOCKET_ERROR) {
            int error = WSAGetLastError();
            if (error == WSAEWOULDBLOCK || error == WSAEINPROGRESS) {
                continue;
            }
            WSASetLastError(error);
            return FALSE;
        }
        if (ret == 0) {
            WSASetLastError(WSAECONNRESET);
            return FALSE;
        }

        used += ret;
        response[used] = '\0';
        if (strstr(response, "\r\n\r\n") != NULL) {
            int status = 0;
            if (sscanf(response, "HTTP/%*d.%*d %d", &status) == 1 && status >= 200 && status < 300) {
                return TRUE;
            }
            WSASetLastError(WSAECONNREFUSED);
            return FALSE;
        }
    }

    WSASetLastError(WSAEMSGSIZE);
    return FALSE;
}

static size_t base64_encode(const unsigned char* input, size_t input_len, char* output, size_t output_len) {
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t read = 0;
    size_t written = 0;

    while (read < input_len) {
        size_t remaining = input_len - read;
        unsigned int octet_a = input[read++];
        unsigned int octet_b = remaining > 1 ? input[read++] : 0;
        unsigned int octet_c = remaining > 2 ? input[read++] : 0;
        unsigned int triple = (octet_a << 16) | (octet_b << 8) | octet_c;

        if (written + 4 >= output_len) {
            return 0;
        }

        output[written++] = table[(triple >> 18) & 0x3F];
        output[written++] = table[(triple >> 12) & 0x3F];
        output[written++] = remaining > 1 ? table[(triple >> 6) & 0x3F] : '=';
        output[written++] = remaining > 2 ? table[triple & 0x3F] : '=';
    }

    if (written >= output_len) {
        return 0;
    }
    output[written] = '\0';
    return written;
}

static BOOL sockaddr_to_connect_host(const struct sockaddr_storage* target, char* output, size_t output_len) {
    char address[INET6_ADDRSTRLEN];
    unsigned short port;

    if (target->ss_family == AF_INET) {
        const struct sockaddr_in* addr = (const struct sockaddr_in*)target;
        if (InetNtopA(AF_INET, (PVOID)&addr->sin_addr, address, (DWORD)sizeof(address)) == NULL) {
            return FALSE;
        }
        port = ntohs(addr->sin_port);
        return snprintf(output, output_len, "%s:%u", address, (unsigned int)port) > 0;
    }

    if (target->ss_family == AF_INET6) {
        const struct sockaddr_in6* addr = (const struct sockaddr_in6*)target;
        if (InetNtopA(AF_INET6, (PVOID)&addr->sin6_addr, address, (DWORD)sizeof(address)) == NULL) {
            return FALSE;
        }
        port = ntohs(addr->sin6_port);
        return snprintf(output, output_len, "[%s]:%u", address, (unsigned int)port) > 0;
    }

    return FALSE;
}

static unsigned short sockaddr_get_port(const struct sockaddr_storage* addr) {
    if (addr->ss_family == AF_INET) {
        return ntohs(((const struct sockaddr_in*)addr)->sin_port);
    }
    if (addr->ss_family == AF_INET6) {
        return ntohs(((const struct sockaddr_in6*)addr)->sin6_port);
    }
    return 0;
}

static BOOL sockaddr_addr_equal(const struct sockaddr_storage* left, const struct sockaddr_storage* right) {
    if (left->ss_family != right->ss_family) {
        return FALSE;
    }
    if (left->ss_family == AF_INET) {
        return memcmp(
            &((const struct sockaddr_in*)left)->sin_addr,
            &((const struct sockaddr_in*)right)->sin_addr,
            sizeof(struct in_addr)) == 0;
    }
    if (left->ss_family == AF_INET6) {
        return memcmp(
            &((const struct sockaddr_in6*)left)->sin6_addr,
            &((const struct sockaddr_in6*)right)->sin6_addr,
            sizeof(struct in6_addr)) == 0;
    }
    return FALSE;
}

static BOOL is_hostname_candidate(PCSTR node_name) {
    struct in_addr ipv4;
    struct in6_addr ipv6;

    if (node_name == NULL || node_name[0] == '\0') {
        return FALSE;
    }
    if (_stricmp(node_name, "localhost") == 0) {
        return FALSE;
    }
    if (InetPtonA(AF_INET, node_name, &ipv4) == 1 ||
        InetPtonA(AF_INET6, node_name, &ipv6) == 1) {
        return FALSE;
    }

    return TRUE;
}

static int find_free_dns_slot_locked(void) {
    int oldest = 0;
    ULONGLONG oldest_tick = g_dns_map[0].created_at;
    ULONGLONG now = GetTickCount64();

    for (int i = 0; i < DNS_MAP_MAX; i++) {
        if (g_dns_map[i].host[0] == '\0' || now - g_dns_map[i].created_at > 600000) {
            return i;
        }
        if (g_dns_map[i].created_at < oldest_tick) {
            oldest_tick = g_dns_map[i].created_at;
            oldest = i;
        }
    }

    return oldest;
}

static void remember_dns_mappings(PCSTR node_name, PADDRINFOA result) {
    if (!g_socket_lock_ready || !is_hostname_candidate(node_name)) {
        return;
    }

    EnterCriticalSection(&g_socket_lock);
    for (PADDRINFOA cursor = result; cursor != NULL; cursor = cursor->ai_next) {
        int index;

        if ((cursor->ai_family != AF_INET && cursor->ai_family != AF_INET6) ||
            cursor->ai_addr == NULL ||
            cursor->ai_addrlen > sizeof(struct sockaddr_storage)) {
            continue;
        }

        index = find_free_dns_slot_locked();
        ZeroMemory(&g_dns_map[index], sizeof(g_dns_map[index]));
        CopyMemory(&g_dns_map[index].addr, cursor->ai_addr, cursor->ai_addrlen);
        copy_slice(g_dns_map[index].host, sizeof(g_dns_map[index].host), node_name, strlen(node_name));
        g_dns_map[index].created_at = GetTickCount64();
    }
    LeaveCriticalSection(&g_socket_lock);

    debug_log_format("remember dns host=%s", node_name);
}

static BOOL lookup_dns_hostname(const struct sockaddr* addr, int addr_len, char* output, size_t output_len) {
    struct sockaddr_storage target;
    unsigned short target_port;
    BOOL found = FALSE;

    if (!g_socket_lock_ready || addr == NULL || addr_len <= 0 || addr_len > (int)sizeof(target)) {
        return FALSE;
    }

    ZeroMemory(&target, sizeof(target));
    CopyMemory(&target, addr, addr_len);
    target_port = sockaddr_get_port(&target);

    EnterCriticalSection(&g_socket_lock);
    for (int i = 0; i < DNS_MAP_MAX; i++) {
        unsigned short mapped_port;

        if (g_dns_map[i].host[0] == '\0' || !sockaddr_addr_equal(&g_dns_map[i].addr, &target)) {
            continue;
        }

        mapped_port = sockaddr_get_port(&g_dns_map[i].addr);
        if (mapped_port != 0 && target_port != 0 && mapped_port != target_port) {
            continue;
        }

        copy_slice(output, output_len, g_dns_map[i].host, strlen(g_dns_map[i].host));
        found = TRUE;
        break;
    }
    LeaveCriticalSection(&g_socket_lock);

    return found;
}

static int WSAAPI hook_getaddrinfo(PCSTR node_name, PCSTR service_name, const ADDRINFOA* hints, PADDRINFOA* result) {
    int ret = g_real_getaddrinfo(node_name, service_name, hints, result);

    if (ret == 0 && result != NULL && *result != NULL) {
        remember_dns_mappings(node_name, *result);
    }

    return ret;
}

static BOOL http_connect_tunnel(SOCKET socket, const struct sockaddr_storage* target, const char* target_host) {
    char host[128];
    char request[1024];
    int request_len;

    if (target_host != NULL && target_host[0] != '\0') {
        unsigned short port = sockaddr_get_port(target);
        if (snprintf(host, sizeof(host), "%s:%u", target_host, (unsigned int)port) <= 0) {
            WSASetLastError(WSAENOBUFS);
            return FALSE;
        }
    } else {
        if (!sockaddr_to_connect_host(target, host, sizeof(host))) {
            WSASetLastError(WSAEAFNOSUPPORT);
            return FALSE;
        }
    }

    if (g_proxy_config.has_auth) {
        char credentials[PROXY_AUTH_MAX * 2 + 2];
        char encoded[PROXY_AUTH_MAX * 3];
        size_t encoded_len;
        int credentials_len = snprintf(credentials, sizeof(credentials), "%s:%s", g_proxy_config.username, g_proxy_config.password);
        if (credentials_len <= 0 || credentials_len >= (int)sizeof(credentials)) {
            WSASetLastError(WSAENOBUFS);
            return FALSE;
        }
        encoded_len = base64_encode((const unsigned char*)credentials, (size_t)credentials_len, encoded, sizeof(encoded));
        if (encoded_len == 0) {
            WSASetLastError(WSAENOBUFS);
            return FALSE;
        }
        request_len = snprintf(
            request,
            sizeof(request),
            "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nProxy-Connection: keep-alive\r\n\r\n",
            host,
            host,
            encoded);
    } else {
        request_len = snprintf(
            request,
            sizeof(request),
            "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n\r\n",
            host,
            host);
    }

    if (request_len <= 0 || request_len >= (int)sizeof(request)) {
        WSASetLastError(WSAENOBUFS);
        return FALSE;
    }

    return send_all(socket, request, request_len) && read_http_connect_response(socket);
}

static BOOL socks5_send_target(SOCKET socket, const struct sockaddr_storage* target, const char* target_host) {
    unsigned char request[4 + 1 + 255 + 2];
    size_t len = 0;
    unsigned short port;

    request[len++] = 0x05;
    request[len++] = 0x01;
    request[len++] = 0x00;
    port = sockaddr_get_port(target);

    if (target_host != NULL && target_host[0] != '\0') {
        size_t host_len = strlen(target_host);
        if (host_len > 255) {
            WSASetLastError(WSAENAMETOOLONG);
            return FALSE;
        }
        request[len++] = 0x03;
        request[len++] = (unsigned char)host_len;
        CopyMemory(request + len, target_host, host_len);
        len += host_len;
        request[len++] = (unsigned char)((port >> 8) & 0xFF);
        request[len++] = (unsigned char)(port & 0xFF);
        return send_all(socket, (const char*)request, (int)len);
    }

    if (target->ss_family == AF_INET) {
        const struct sockaddr_in* addr = (const struct sockaddr_in*)target;
        request[len++] = 0x01;
        CopyMemory(request + len, &addr->sin_addr, 4);
        len += 4;
    } else if (target->ss_family == AF_INET6) {
        const struct sockaddr_in6* addr = (const struct sockaddr_in6*)target;
        request[len++] = 0x04;
        CopyMemory(request + len, &addr->sin6_addr, 16);
        len += 16;
    } else {
        WSASetLastError(WSAEAFNOSUPPORT);
        return FALSE;
    }

    request[len++] = (unsigned char)((port >> 8) & 0xFF);
    request[len++] = (unsigned char)(port & 0xFF);
    return send_all(socket, (const char*)request, (int)len);
}

static BOOL socks5_read_connect_response(SOCKET socket) {
    unsigned char header[4];
    unsigned char extra[260];
    int extra_len;

    if (!recv_exact(socket, (char*)header, sizeof(header))) {
        return FALSE;
    }
    if (header[0] != 0x05 || header[1] != 0x00) {
        WSASetLastError(WSAECONNREFUSED);
        return FALSE;
    }

    if (header[3] == 0x01) {
        extra_len = 4 + 2;
    } else if (header[3] == 0x04) {
        extra_len = 16 + 2;
    } else if (header[3] == 0x03) {
        if (!recv_exact(socket, (char*)extra, 1)) {
            return FALSE;
        }
        extra_len = extra[0] + 2;
    } else {
        WSASetLastError(WSAEINVAL);
        return FALSE;
    }

    return recv_exact(socket, (char*)extra, extra_len);
}

static BOOL socks5_tunnel(SOCKET socket, const struct sockaddr_storage* target, const char* target_host) {
    unsigned char greeting[4];
    unsigned char response[2];

    if (g_proxy_config.has_auth) {
        greeting[0] = 0x05;
        greeting[1] = 0x02;
        greeting[2] = 0x00;
        greeting[3] = 0x02;
        if (!send_all(socket, (const char*)greeting, 4)) {
            return FALSE;
        }
    } else {
        greeting[0] = 0x05;
        greeting[1] = 0x01;
        greeting[2] = 0x00;
        if (!send_all(socket, (const char*)greeting, 3)) {
            return FALSE;
        }
    }

    if (!recv_exact(socket, (char*)response, 2) || response[0] != 0x05) {
        WSASetLastError(WSAECONNREFUSED);
        return FALSE;
    }

    if (response[1] == 0x02) {
        unsigned char auth[PROXY_AUTH_MAX * 2 + 3];
        unsigned char auth_response[2];
        size_t username_len = strlen(g_proxy_config.username);
        size_t password_len = strlen(g_proxy_config.password);
        size_t len = 0;

        if (!g_proxy_config.has_auth || username_len > 255 || password_len > 255) {
            WSASetLastError(WSAECONNREFUSED);
            return FALSE;
        }

        auth[len++] = 0x01;
        auth[len++] = (unsigned char)username_len;
        CopyMemory(auth + len, g_proxy_config.username, username_len);
        len += username_len;
        auth[len++] = (unsigned char)password_len;
        CopyMemory(auth + len, g_proxy_config.password, password_len);
        len += password_len;

        if (!send_all(socket, (const char*)auth, (int)len) ||
            !recv_exact(socket, (char*)auth_response, 2) ||
            auth_response[0] != 0x01 ||
            auth_response[1] != 0x00) {
            WSASetLastError(WSAECONNREFUSED);
            return FALSE;
        }
    } else if (response[1] != 0x00) {
        WSASetLastError(WSAECONNREFUSED);
        return FALSE;
    }

    return socks5_send_target(socket, target, target_host) && socks5_read_connect_response(socket);
}

static BOOL resolve_proxy_address(int family, struct sockaddr_storage* output, int* output_len) {
    struct addrinfo hints;
    struct addrinfo* result = NULL;
    struct addrinfo* cursor;
    char port[16];
    int ret;

    ZeroMemory(&hints, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_family = family == AF_INET6 ? AF_UNSPEC : AF_INET;
    snprintf(port, sizeof(port), "%u", (unsigned int)g_proxy_config.port);

    ret = g_real_getaddrinfo(g_proxy_config.host, port, &hints, &result);
    if (ret != 0 || result == NULL) {
        WSASetLastError(WSAHOST_NOT_FOUND);
        return FALSE;
    }

    for (cursor = result; cursor != NULL; cursor = cursor->ai_next) {
        if (cursor->ai_family == family && cursor->ai_addrlen <= sizeof(*output)) {
            CopyMemory(output, cursor->ai_addr, cursor->ai_addrlen);
            *output_len = (int)cursor->ai_addrlen;
            freeaddrinfo(result);
            return TRUE;
        }
    }

    if (family == AF_INET6) {
        for (cursor = result; cursor != NULL; cursor = cursor->ai_next) {
            if (cursor->ai_family == AF_INET && cursor->ai_addrlen == sizeof(struct sockaddr_in)) {
                const struct sockaddr_in* ipv4 = (const struct sockaddr_in*)cursor->ai_addr;
                struct sockaddr_in6 mapped;
                ZeroMemory(&mapped, sizeof(mapped));
                mapped.sin6_family = AF_INET6;
                mapped.sin6_port = ipv4->sin_port;
                mapped.sin6_addr.u.Byte[10] = 0xFF;
                mapped.sin6_addr.u.Byte[11] = 0xFF;
                CopyMemory(&mapped.sin6_addr.u.Byte[12], &ipv4->sin_addr, 4);
                CopyMemory(output, &mapped, sizeof(mapped));
                *output_len = sizeof(mapped);
                freeaddrinfo(result);
                return TRUE;
            }
        }
    }

    freeaddrinfo(result);
    WSASetLastError(WSAEAFNOSUPPORT);
    return FALSE;
}

static BOOL is_private_or_local_ipv4(unsigned long host_order_addr) {
    unsigned int a = (unsigned int)((host_order_addr >> 24) & 0xFF);
    unsigned int b = (unsigned int)((host_order_addr >> 16) & 0xFF);

    return a == 0 ||
        a == 10 ||
        a == 127 ||
        (a == 169 && b == 254) ||
        (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 && b == 168) ||
        a >= 224;
}

static BOOL is_private_or_local_ipv6(const IN6_ADDR* addr) {
    if (IN6_IS_ADDR_UNSPECIFIED(addr) ||
        IN6_IS_ADDR_LOOPBACK(addr) ||
        IN6_IS_ADDR_MULTICAST(addr) ||
        IN6_IS_ADDR_LINKLOCAL(addr) ||
        IN6_IS_ADDR_SITELOCAL(addr)) {
        return TRUE;
    }

    if ((addr->u.Byte[0] & 0xFE) == 0xFC) {
        return TRUE;
    }

    if (IN6_IS_ADDR_V4MAPPED(addr)) {
        unsigned long ipv4;
        CopyMemory(&ipv4, &addr->u.Byte[12], 4);
        return is_private_or_local_ipv4(ntohl(ipv4));
    }

    return FALSE;
}

static BOOL should_proxy_target(const struct sockaddr* name, int namelen) {
    if (!has_proxy_config() || name == NULL || namelen <= 0) {
        return FALSE;
    }

    if (name->sa_family == AF_INET && namelen >= (int)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in* addr = (const struct sockaddr_in*)name;
        if (addr->sin_port == 0) {
            return FALSE;
        }
        return !is_private_or_local_ipv4(ntohl(addr->sin_addr.s_addr));
    }

    if (name->sa_family == AF_INET6 && namelen >= (int)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6* addr = (const struct sockaddr_in6*)name;
        if (addr->sin6_port == 0) {
            return FALSE;
        }
        return !is_private_or_local_ipv6(&addr->sin6_addr);
    }

    return FALSE;
}

static int find_socket_locked(SOCKET socket) {
    for (int i = 0; i < SOCKET_TRACK_MAX; i++) {
        if (g_socket_items[i].socket == socket) {
            return i;
        }
    }
    return -1;
}

static int find_free_socket_slot_locked(void) {
    int oldest = 0;
    ULONGLONG oldest_tick = g_socket_items[0].created_at;
    ULONGLONG now = GetTickCount64();

    for (int i = 0; i < SOCKET_TRACK_MAX; i++) {
        if (g_socket_items[i].socket == INVALID_SOCKET ||
            g_socket_items[i].socket == 0 ||
            now - g_socket_items[i].created_at > 30000) {
            return i;
        }

        if (g_socket_items[i].created_at < oldest_tick) {
            oldest_tick = g_socket_items[i].created_at;
            oldest = i;
        }
    }

    return oldest;
}

static void track_socket(SOCKET socket, const struct sockaddr* target, int target_len) {
    int index;
    char target_text[128];
    char mapped_host[PROXY_HOST_MAX];
    BOOL has_mapped_host = lookup_dns_hostname(target, target_len, mapped_host, sizeof(mapped_host));

    if (!g_socket_lock_ready || target_len > (int)sizeof(struct sockaddr_storage)) {
        return;
    }

    if (sockaddr_to_connect_host((const struct sockaddr_storage*)target, target_text, sizeof(target_text))) {
        debug_log_format(
            "track socket=%llu target=%s host=%s",
            (unsigned long long)socket,
            target_text,
            has_mapped_host ? mapped_host : "");
    }

    EnterCriticalSection(&g_socket_lock);
    index = find_socket_locked(socket);
    if (index < 0) {
        index = find_free_socket_slot_locked();
    }

    ZeroMemory(&g_socket_items[index], sizeof(g_socket_items[index]));
    g_socket_items[index].socket = socket;
    CopyMemory(&g_socket_items[index].target, target, target_len);
    if (has_mapped_host) {
        copy_slice(g_socket_items[index].target_host, sizeof(g_socket_items[index].target_host), mapped_host, strlen(mapped_host));
        g_socket_items[index].has_target_host = TRUE;
    }
    g_socket_items[index].state = TUNNEL_PENDING;
    g_socket_items[index].created_at = GetTickCount64();
    LeaveCriticalSection(&g_socket_lock);
}

static void remove_socket(SOCKET socket) {
    if (!g_socket_lock_ready) {
        return;
    }

    EnterCriticalSection(&g_socket_lock);
    int index = find_socket_locked(socket);
    if (index >= 0) {
        ZeroMemory(&g_socket_items[index], sizeof(g_socket_items[index]));
        g_socket_items[index].socket = INVALID_SOCKET;
    }
    LeaveCriticalSection(&g_socket_lock);
}

static int begin_tunnel(SOCKET socket, struct sockaddr_storage* target, char* target_host, size_t target_host_len, BOOL* has_target_host) {
    int result = 0;
    int index;

    if (!g_socket_lock_ready) {
        return 0;
    }

    EnterCriticalSection(&g_socket_lock);
    index = find_socket_locked(socket);
    if (index >= 0) {
        if (g_socket_items[index].state == TUNNEL_PENDING) {
            CopyMemory(target, &g_socket_items[index].target, sizeof(*target));
            if (g_socket_items[index].has_target_host) {
                copy_slice(target_host, target_host_len, g_socket_items[index].target_host, strlen(g_socket_items[index].target_host));
                *has_target_host = TRUE;
            } else {
                if (target_host_len > 0) {
                    target_host[0] = '\0';
                }
                *has_target_host = FALSE;
            }
            g_socket_items[index].state = TUNNEL_CONNECTING;
            result = 1;
        } else if (g_socket_items[index].state == TUNNEL_CONNECTING) {
            result = -1;
        } else if (g_socket_items[index].state == TUNNEL_FAILED) {
            result = -2;
        }
    }
    LeaveCriticalSection(&g_socket_lock);

    return result;
}

static tunnel_state_t get_tunnel_state(SOCKET socket) {
    tunnel_state_t state = TUNNEL_NONE;
    int index;

    if (!g_socket_lock_ready) {
        return TUNNEL_NONE;
    }

    EnterCriticalSection(&g_socket_lock);
    index = find_socket_locked(socket);
    if (index >= 0) {
        state = g_socket_items[index].state;
    }
    LeaveCriticalSection(&g_socket_lock);

    return state;
}

static void complete_tunnel(SOCKET socket, BOOL success) {
    int index;

    if (!g_socket_lock_ready) {
        return;
    }

    EnterCriticalSection(&g_socket_lock);
    index = find_socket_locked(socket);
    if (index >= 0) {
        g_socket_items[index].state = success ? TUNNEL_READY : TUNNEL_FAILED;
    }
    LeaveCriticalSection(&g_socket_lock);
}

static BOOL establish_tunnel(SOCKET socket, const struct sockaddr_storage* target, const char* target_host) {
    BOOL success = FALSE;
    int error;
    char target_text[128];

    if (!wait_connect_complete(socket)) {
        error = WSAGetLastError();
        debug_log_format("proxy connect incomplete socket=%llu error=%d", (unsigned long long)socket, error);
        WSASetLastError(error);
        return FALSE;
    }

    if (sockaddr_to_connect_host(target, target_text, sizeof(target_text))) {
        debug_log_format(
            "establish tunnel socket=%llu target=%s host=%s kind=%d",
            (unsigned long long)socket,
            target_text,
            target_host != NULL ? target_host : "",
            (int)g_proxy_config.kind);
    }

    if (g_proxy_config.kind == PROXY_KIND_HTTP) {
        success = http_connect_tunnel(socket, target, target_host);
    } else if (g_proxy_config.kind == PROXY_KIND_SOCKS5) {
        success = socks5_tunnel(socket, target, target_host);
    } else {
        WSASetLastError(WSAEINVAL);
        success = FALSE;
    }

    error = WSAGetLastError();
    debug_log_format("tunnel result socket=%llu success=%d error=%d", (unsigned long long)socket, (int)success, error);
    if (!success) {
        WSASetLastError(error);
    }
    return success;
}

static BOOL ensure_tunnel_ready(SOCKET socket) {
    DWORD start = GetTickCount();

    for (;;) {
        struct sockaddr_storage target;
        char target_host[PROXY_HOST_MAX];
        BOOL has_target_host = FALSE;
        int begin = begin_tunnel(socket, &target, target_host, sizeof(target_host), &has_target_host);

        if (begin == 0) {
            return TRUE;
        }
        if (begin == 1) {
            BOOL success = establish_tunnel(socket, &target, has_target_host ? target_host : NULL);
            complete_tunnel(socket, success);
            return success;
        }
        if (begin == -2) {
            WSASetLastError(WSAECONNREFUSED);
            return FALSE;
        }

        if (GetTickCount() - start > TUNNEL_TIMEOUT_MS) {
            WSASetLastError(WSAETIMEDOUT);
            return FALSE;
        }

        Sleep(5);
        if (get_tunnel_state(socket) == TUNNEL_READY) {
            return TRUE;
        }
    }
}

static int proxy_connect_common(SOCKET socket, const struct sockaddr* name, int namelen, BOOL use_wsa_connect, LPWSABUF caller_data, LPWSABUF callee_data, LPQOS sqos, LPQOS gqos) {
    struct sockaddr_storage proxy_addr;
    BOOL proxy_target;
    int proxy_len = 0;
    int ret;
    int error;

    proxy_target = should_proxy_target(name, namelen);
    if (!proxy_target) {
        if (use_wsa_connect) {
            return g_real_wsa_connect(socket, name, namelen, caller_data, callee_data, sqos, gqos);
        }
        return g_real_connect(socket, name, namelen);
    }

    if (use_wsa_connect &&
        ((caller_data != NULL && caller_data->len != 0) || callee_data != NULL || sqos != NULL || gqos != NULL)) {
        debug_log_a("WSAConnect CallerData/QOS is unsupported; proxied connection blocked");
        WSASetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    }

    if (!resolve_proxy_address(name->sa_family, &proxy_addr, &proxy_len)) {
        error = WSAGetLastError();
        if (error == 0) {
            error = WSAHOST_NOT_FOUND;
        }
        debug_log_format("proxy resolve failed family=%d error=%d; direct connection blocked", name->sa_family, error);
        WSASetLastError(error);
        return SOCKET_ERROR;
    }

    if (use_wsa_connect) {
        ret = g_real_wsa_connect(socket, (const struct sockaddr*)&proxy_addr, proxy_len, caller_data, callee_data, sqos, gqos);
    } else {
        ret = g_real_connect(socket, (const struct sockaddr*)&proxy_addr, proxy_len);
    }

    if (ret == 0) {
        debug_log_format("connect redirected socket=%llu immediate=1", (unsigned long long)socket);
        track_socket(socket, name, namelen);
        return 0;
    }

    error = WSAGetLastError();
    if (error == WSAEWOULDBLOCK || error == WSAEINPROGRESS || error == WSAEALREADY) {
        debug_log_format("connect redirected socket=%llu pending error=%d", (unsigned long long)socket, error);
        track_socket(socket, name, namelen);
    } else {
        debug_log_format("connect to proxy failed socket=%llu error=%d", (unsigned long long)socket, error);
    }
    WSASetLastError(error);
    return ret;
}

static int WSAAPI hook_connect(SOCKET socket, const struct sockaddr* name, int namelen) {
    return proxy_connect_common(socket, name, namelen, FALSE, NULL, NULL, NULL, NULL);
}

static int WSAAPI hook_wsa_connect(SOCKET socket, const struct sockaddr* name, int namelen, LPWSABUF caller_data, LPWSABUF callee_data, LPQOS sqos, LPQOS gqos) {
    return proxy_connect_common(socket, name, namelen, TRUE, caller_data, callee_data, sqos, gqos);
}

static int WSAAPI hook_send(SOCKET socket, const char* buffer, int len, int flags) {
    if (len > 0 && !ensure_tunnel_ready(socket)) {
        return SOCKET_ERROR;
    }

    return g_real_send(socket, buffer, len, flags);
}

static int WSAAPI hook_wsa_send(SOCKET socket, LPWSABUF buffers, DWORD buffer_count, LPDWORD sent, DWORD flags, LPWSAOVERLAPPED overlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE completion_routine) {
    DWORD total_len = 0;

    for (DWORD i = 0; i < buffer_count; i++) {
        total_len += buffers[i].len;
    }

    if (total_len > 0 && !ensure_tunnel_ready(socket)) {
        if (sent != NULL) {
            *sent = 0;
        }
        return SOCKET_ERROR;
    }

    return g_real_wsa_send(socket, buffers, buffer_count, sent, flags, overlapped, completion_routine);
}

static int WSAAPI hook_closesocket(SOCKET socket) {
    remove_socket(socket);
    return g_real_closesocket(socket);
}

static LPCWSTR path_file_name(LPCWSTR path) {
    LPCWSTR separator;

    if (path == NULL) {
        return NULL;
    }
    separator = wcsrchr(path, L'\\');
    if (separator == NULL) {
        separator = wcsrchr(path, L'/');
    }
    return separator == NULL ? path : separator + 1;
}

static BOOL copy_parent_path(LPCWSTR path, LPWSTR output, size_t output_len) {
    wchar_t* separator;

    if (path == NULL || output == NULL || output_len == 0 || wcslen(path) >= output_len) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    wcscpy_s(output, output_len, path);
    separator = wcsrchr(output, L'\\');
    if (separator == NULL) {
        separator = wcsrchr(output, L'/');
    }
    if (separator == NULL || separator == output) {
        SetLastError(ERROR_BAD_PATHNAME);
        return FALSE;
    }
    *separator = L'\0';
    return TRUE;
}

static BOOL combine_path(LPCWSTR directory, LPCWSTR file_name, LPWSTR output, size_t output_len) {
    size_t directory_len;
    size_t file_name_len;
    BOOL needs_separator;

    if (directory == NULL || file_name == NULL || output == NULL || output_len == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    directory_len = wcslen(directory);
    file_name_len = wcslen(file_name);
    needs_separator = directory_len > 0 && directory[directory_len - 1] != L'\\' && directory[directory_len - 1] != L'/';
    if (directory_len + (needs_separator ? 1 : 0) + file_name_len + 1 > output_len) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    wcscpy_s(output, output_len, directory);
    if (needs_separator) {
        wcscat_s(output, output_len, L"\\");
    }
    wcscat_s(output, output_len, file_name);
    return TRUE;
}

static BOOL is_versioned_app_name(LPCWSTR name) {
    LPCWSTR cursor;
    BOOL has_digit = FALSE;

    if (name == NULL || _wcsnicmp(name, L"app-", 4) != 0) {
        return FALSE;
    }
    cursor = name + 4;
    if (*cursor == L'\0') {
        return FALSE;
    }
    for (; *cursor != L'\0'; cursor++) {
        if (*cursor >= L'0' && *cursor <= L'9') {
            has_digit = TRUE;
            continue;
        }
        if (*cursor != L'.' || !has_digit || cursor[1] == L'\0') {
            return FALSE;
        }
        has_digit = FALSE;
    }
    return has_digit;
}

static BOOL is_discord_executable_name(LPCWSTR name) {
    return name != NULL &&
        (lstrcmpiW(name, L"Discord.exe") == 0 ||
         lstrcmpiW(name, L"DiscordCanary.exe") == 0 ||
         lstrcmpiW(name, L"DiscordPTB.exe") == 0 ||
         lstrcmpiW(name, L"DiscordDevelopment.exe") == 0);
}

static BOOL looks_like_discord_executable_name(LPCWSTR name) {
    size_t len;

    if (name == NULL) {
        return FALSE;
    }
    len = wcslen(name);
    return len >= 11 && _wcsnicmp(name, L"Discord", 7) == 0 &&
        _wcsicmp(name + len - 4, L".exe") == 0;
}

static BOOL is_complete_executable_name(LPCWSTR name) {
    size_t len;

    if (name == NULL) {
        return FALSE;
    }
    len = wcslen(name);
    return len > 4 && _wcsicmp(name + len - 4, L".exe") == 0;
}

int discord_proxy_hook_classify_child_hint(
    LPCWSTR application_name,
    LPCWSTR command_line) {
    LPCWSTR executable_name;
    LPWSTR* arguments;
    int argument_count = 0;
    hook_child_hint_t hint;

    if (application_name != NULL && application_name[0] != L'\0') {
        executable_name = path_file_name(application_name);
        if (looks_like_discord_executable_name(executable_name)) {
            return HOOK_CHILD_HINT_DISCORD;
        }
        return is_complete_executable_name(executable_name)
            ? HOOK_CHILD_HINT_OTHER
            : HOOK_CHILD_HINT_UNKNOWN;
    }
    if (command_line == NULL || command_line[0] == L'\0') {
        return HOOK_CHILD_HINT_UNKNOWN;
    }

    arguments = CommandLineToArgvW(command_line, &argument_count);
    if (arguments == NULL || argument_count == 0 || arguments[0][0] == L'\0') {
        if (arguments != NULL) {
            LocalFree(arguments);
        }
        return HOOK_CHILD_HINT_UNKNOWN;
    }

    executable_name = path_file_name(arguments[0]);
    if (looks_like_discord_executable_name(executable_name)) {
        hint = HOOK_CHILD_HINT_DISCORD;
    } else if (is_complete_executable_name(executable_name)) {
        hint = HOOK_CHILD_HINT_OTHER;
    } else {
        hint = HOOK_CHILD_HINT_UNKNOWN;
    }
    LocalFree(arguments);
    return hint;
}

int discord_proxy_hook_resolve_install_root(
    LPCWSTR module_dir,
    LPCWSTR process_path,
    LPWSTR install_root,
    size_t install_root_len) {
    wchar_t process_dir[HOOK_PATH_MAX];

    if (module_dir == NULL || module_dir[0] == L'\0' ||
        process_path == NULL || process_path[0] == L'\0' ||
        install_root == NULL || install_root_len == 0 ||
        !is_discord_executable_name(path_file_name(process_path)) ||
        !copy_parent_path(process_path, process_dir, HOOK_PATH_MAX) ||
        lstrcmpiW(process_dir, module_dir) != 0) {
        if (install_root != NULL && install_root_len > 0) {
            install_root[0] = L'\0';
        }
        SetLastError(ERROR_BAD_PATHNAME);
        return HOOK_INSTALL_LAYOUT_INVALID;
    }

    if (is_versioned_app_name(path_file_name(module_dir))) {
        if (!copy_parent_path(module_dir, install_root, install_root_len)) {
            return HOOK_INSTALL_LAYOUT_INVALID;
        }
        return HOOK_INSTALL_LAYOUT_VERSIONED;
    }

    if (wcslen(module_dir) >= install_root_len) {
        install_root[0] = L'\0';
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return HOOK_INSTALL_LAYOUT_INVALID;
    }
    wcscpy_s(install_root, install_root_len, module_dir);
    return HOOK_INSTALL_LAYOUT_PORTABLE;
}

static BOOL initialize_install_paths(void) {
    DWORD len = GetModuleFileNameW(g_module, g_module_path, HOOK_PATH_MAX);
    wchar_t process_path[HOOK_PATH_MAX];
    DWORD process_len = GetModuleFileNameW(NULL, process_path, HOOK_PATH_MAX);

    if (len == 0 || len >= HOOK_PATH_MAX ||
        !copy_parent_path(g_module_path, g_module_dir, HOOK_PATH_MAX) ||
        process_len == 0 || process_len >= HOOK_PATH_MAX) {
        SetLastError(ERROR_BAD_PATHNAME);
        goto failure;
    }
    g_install_layout = (hook_install_layout_t)discord_proxy_hook_resolve_install_root(
        g_module_dir,
        process_path,
        g_install_root,
        HOOK_PATH_MAX);
    if (g_install_layout == HOOK_INSTALL_LAYOUT_INVALID) {
        goto failure;
    }
    return TRUE;

failure:
    g_module_path[0] = L'\0';
    g_module_dir[0] = L'\0';
    g_install_root[0] = L'\0';
    g_install_layout = HOOK_INSTALL_LAYOUT_INVALID;
    return FALSE;
}

static int classify_managed_discord_child(LPCWSTR image_path, LPWSTR app_dir, size_t app_dir_len) {
    wchar_t child_root[HOOK_PATH_MAX];
    DWORD attributes;

    if (g_install_layout == HOOK_INSTALL_LAYOUT_INVALID ||
        g_install_root[0] == L'\0' ||
        !is_discord_executable_name(path_file_name(image_path)) ||
        !copy_parent_path(image_path, app_dir, app_dir_len)) {
        return 0;
    }
    if (g_install_layout == HOOK_INSTALL_LAYOUT_PORTABLE) {
        if (lstrcmpiW(app_dir, g_module_dir) != 0) {
            return 0;
        }
    } else if (!is_versioned_app_name(path_file_name(app_dir)) ||
               !copy_parent_path(app_dir, child_root, HOOK_PATH_MAX) ||
               lstrcmpiW(child_root, g_install_root) != 0) {
        return 0;
    }

    attributes = GetFileAttributesW(app_dir);
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        SetLastError(ERROR_ACCESS_DENIED);
        return -1;
    }
    return 1;
}

static BOOL regular_file_exists(LPCWSTR path) {
    DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return FALSE;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        SetLastError(ERROR_DIRECTORY);
        return FALSE;
    }
    return TRUE;
}

static hook_file_match_t compare_files(LPCWSTR left_path, LPCWSTR right_path) {
    HANDLE left = INVALID_HANDLE_VALUE;
    HANDLE right = INVALID_HANDLE_VALUE;
    LARGE_INTEGER left_size;
    LARGE_INTEGER right_size;
    BYTE left_buffer[16384];
    BYTE right_buffer[16384];
    hook_file_match_t result = HOOK_FILE_MATCH_ERROR;
    DWORD error = ERROR_SUCCESS;

    left = CreateFileW(left_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (left == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        goto cleanup;
    }
    right = CreateFileW(right_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (right == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        goto cleanup;
    }
    if (!GetFileSizeEx(left, &left_size) || !GetFileSizeEx(right, &right_size)) {
        error = GetLastError();
        goto cleanup;
    }
    if (left_size.QuadPart != right_size.QuadPart) {
        result = HOOK_FILE_MATCH_NO;
        goto cleanup;
    }

    for (;;) {
        DWORD left_read = 0;
        DWORD right_read = 0;
        if (!ReadFile(left, left_buffer, sizeof(left_buffer), &left_read, NULL)) {
            error = GetLastError();
            goto cleanup;
        }
        if (!ReadFile(right, right_buffer, sizeof(right_buffer), &right_read, NULL)) {
            error = GetLastError();
            goto cleanup;
        }
        if (left_read != right_read || memcmp(left_buffer, right_buffer, left_read) != 0) {
            result = HOOK_FILE_MATCH_NO;
            goto cleanup;
        }
        if (left_read == 0) {
            result = HOOK_FILE_MATCH_YES;
            break;
        }
    }

cleanup:
    if (left != INVALID_HANDLE_VALUE) {
        CloseHandle(left);
    }
    if (right != INVALID_HANDLE_VALUE) {
        CloseHandle(right);
    }
    if (result == HOOK_FILE_MATCH_ERROR) {
        SetLastError(error == ERROR_SUCCESS ? ERROR_READ_FAULT : error);
    }
    return result;
}

static hook_file_match_t file_contains_bytes(LPCWSTR path, const BYTE* needle, DWORD needle_len) {
    HANDLE file = INVALID_HANDLE_VALUE;
    BYTE buffer[16384];
    DWORD carry = 0;
    DWORD error = ERROR_SUCCESS;
    hook_file_match_t result = HOOK_FILE_MATCH_ERROR;

    if (path == NULL || needle == NULL || needle_len == 0 || needle_len >= sizeof(buffer)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return HOOK_FILE_MATCH_ERROR;
    }

    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return HOOK_FILE_MATCH_ERROR;
    }

    for (;;) {
        DWORD bytes_read = 0;
        DWORD total;
        if (!ReadFile(file, buffer + carry, (DWORD)sizeof(buffer) - carry, &bytes_read, NULL)) {
            error = GetLastError();
            goto cleanup;
        }
        total = carry + bytes_read;
        if (total >= needle_len) {
            for (DWORD index = 0; index <= total - needle_len; index++) {
                if (memcmp(buffer + index, needle, needle_len) == 0) {
                    result = HOOK_FILE_MATCH_YES;
                    goto cleanup;
                }
            }
        }
        if (bytes_read == 0) {
            result = HOOK_FILE_MATCH_NO;
            goto cleanup;
        }
        carry = total < needle_len - 1 ? total : needle_len - 1;
        if (carry > 0) {
            memmove(buffer, buffer + total - carry, carry);
        }
    }

cleanup:
    CloseHandle(file);
    if (result == HOOK_FILE_MATCH_ERROR) {
        SetLastError(error == ERROR_SUCCESS ? ERROR_READ_FAULT : error);
    }
    return result;
}

static hook_file_match_t target_dll_is_owned(LPCWSTR target_dll) {
    static const char legacy_log_marker[] = "discord-proxy-hook.log";
    static const char legacy_config_marker[] = ".\\proxy.ini";
    static const wchar_t legacy_log_marker_wide[] = L"discord-proxy-hook.log";
    static const wchar_t legacy_config_marker_wide[] = L".\\proxy.ini";
    hook_file_match_t match;
    hook_file_match_t log_match;
    hook_file_match_t config_match;

    match = file_contains_bytes(
        target_dll,
        (const BYTE*)HOOK_BINARY_MARKER,
        (DWORD)(sizeof(HOOK_BINARY_MARKER) - 1));
    if (match != HOOK_FILE_MATCH_NO) {
        return match;
    }

    log_match = file_contains_bytes(
        target_dll,
        (const BYTE*)legacy_log_marker,
        (DWORD)(sizeof(legacy_log_marker) - 1));
    if (log_match == HOOK_FILE_MATCH_NO) {
        log_match = file_contains_bytes(
            target_dll,
            (const BYTE*)legacy_log_marker_wide,
            (DWORD)(sizeof(legacy_log_marker_wide) - sizeof(wchar_t)));
    }
    if (log_match != HOOK_FILE_MATCH_YES) {
        return log_match;
    }

    config_match = file_contains_bytes(
        target_dll,
        (const BYTE*)legacy_config_marker,
        (DWORD)(sizeof(legacy_config_marker) - 1));
    if (config_match == HOOK_FILE_MATCH_NO) {
        config_match = file_contains_bytes(
            target_dll,
            (const BYTE*)legacy_config_marker_wide,
            (DWORD)(sizeof(legacy_config_marker_wide) - sizeof(wchar_t)));
    }
    return config_match;
}

static hook_target_dll_state_t classify_target_dll(LPCWSTR source_dll, LPCWSTR target_dll) {
    DWORD attributes = GetFileAttributesW(target_dll);
    hook_file_match_t match;

    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            return HOOK_TARGET_DLL_REPLACE;
        }
        return HOOK_TARGET_DLL_ERROR;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        SetLastError(ERROR_ACCESS_DENIED);
        return HOOK_TARGET_DLL_ERROR;
    }

    match = compare_files(source_dll, target_dll);
    if (match == HOOK_FILE_MATCH_ERROR) {
        return HOOK_TARGET_DLL_ERROR;
    }
    if (match == HOOK_FILE_MATCH_YES) {
        return HOOK_TARGET_DLL_CURRENT;
    }

    match = target_dll_is_owned(target_dll);
    if (match == HOOK_FILE_MATCH_ERROR) {
        return HOOK_TARGET_DLL_ERROR;
    }
    if (match == HOOK_FILE_MATCH_YES) {
        return HOOK_TARGET_DLL_REPLACE;
    }

    SetLastError(ERROR_ALREADY_EXISTS);
    return HOOK_TARGET_DLL_ERROR;
}

static BOOL copy_file_atomically(LPCWSTR source, LPCWSTR target) {
    wchar_t temporary[HOOK_PATH_MAX];
    HANDLE file;
    DWORD error;

    if (swprintf_s(
            temporary,
            HOOK_PATH_MAX,
            L"%ls.discord-proxy.%lu.%lu.tmp",
            target,
            GetCurrentProcessId(),
            GetCurrentThreadId()) < 0) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!DeleteFileW(temporary)) {
        error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) {
            SetLastError(error);
            return FALSE;
        }
    }
    if (!CopyFileW(source, temporary, FALSE)) {
        return FALSE;
    }

    file = CreateFileW(temporary, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        DeleteFileW(temporary);
        SetLastError(error);
        return FALSE;
    }
    if (!FlushFileBuffers(file)) {
        error = GetLastError();
        CloseHandle(file);
        DeleteFileW(temporary);
        SetLastError(error);
        return FALSE;
    }
    CloseHandle(file);

    if (!MoveFileExW(temporary, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = GetLastError();
        DeleteFileW(temporary);
        SetLastError(error);
        return FALSE;
    }
    return TRUE;
}

static BOOL reconcile_child_app(LPCWSTR app_dir) {
    wchar_t source_config[HOOK_PATH_MAX];
    wchar_t source_owner[HOOK_PATH_MAX];
    wchar_t target_dll[HOOK_PATH_MAX];
    wchar_t target_config[HOOK_PATH_MAX];
    wchar_t target_owner[HOOK_PATH_MAX];

    hook_target_dll_state_t target_dll_state;

    if (g_module_path[0] == L'\0' ||
        !module_sibling_path(HOOK_CONFIG_NAME, source_config, HOOK_PATH_MAX) ||
        !module_sibling_path(HOOK_OWNER_NAME, source_owner, HOOK_PATH_MAX) ||
        !regular_file_exists(g_module_path) ||
        !regular_file_exists(source_config) ||
        !regular_file_exists(source_owner) ||
        !combine_path(app_dir, L"version.dll", target_dll, HOOK_PATH_MAX) ||
        !combine_path(app_dir, HOOK_CONFIG_NAME, target_config, HOOK_PATH_MAX) ||
        !combine_path(app_dir, HOOK_OWNER_NAME, target_owner, HOOK_PATH_MAX)) {
        return FALSE;
    }

    if (lstrcmpiW(app_dir, g_module_dir) == 0) {
        return TRUE;
    }

    target_dll_state = classify_target_dll(g_module_path, target_dll);
    if (target_dll_state == HOOK_TARGET_DLL_ERROR ||
        (target_dll_state == HOOK_TARGET_DLL_REPLACE &&
         !copy_file_atomically(g_module_path, target_dll)) ||
        !copy_file_atomically(source_owner, target_owner)) {
        return FALSE;
    }
    if (!copy_file_atomically(source_config, target_config)) {
        return FALSE;
    }

    debug_log_format("propagated hook to %ls", app_dir);
    return TRUE;
}

static void fail_created_process(LPPROCESS_INFORMATION process_information, DWORD error) {
    if (process_information->hProcess != NULL) {
        TerminateProcess(process_information->hProcess, error == 0 ? ERROR_GEN_FAILURE : error);
        WaitForSingleObject(process_information->hProcess, 5000);
    }
    if (process_information->hThread != NULL) {
        CloseHandle(process_information->hThread);
    }
    if (process_information->hProcess != NULL) {
        CloseHandle(process_information->hProcess);
    }
    ZeroMemory(process_information, sizeof(*process_information));
    SetLastError(error == 0 ? ERROR_GEN_FAILURE : error);
}

static BOOL WINAPI hook_create_process_w(
    LPCWSTR application_name,
    LPWSTR command_line,
    LPSECURITY_ATTRIBUTES process_attributes,
    LPSECURITY_ATTRIBUTES thread_attributes,
    BOOL inherit_handles,
    DWORD creation_flags,
    LPVOID environment,
    LPCWSTR current_directory,
    LPSTARTUPINFOW startup_info,
    LPPROCESS_INFORMATION process_information) {
    wchar_t image_path[HOOK_PATH_MAX];
    wchar_t app_dir[HOOK_PATH_MAX];
    DWORD image_path_len = HOOK_PATH_MAX;
    DWORD create_error;
    DWORD failure_error;
    int child_classification;
    BOOL caller_requested_suspended = (creation_flags & CREATE_SUSPENDED) != 0;
    BOOL created;

    if (process_information == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    created = g_real_create_process_w(
        application_name,
        command_line,
        process_attributes,
        thread_attributes,
        inherit_handles,
        creation_flags | CREATE_SUSPENDED,
        environment,
        current_directory,
        startup_info,
        process_information);
    if (!created) {
        return FALSE;
    }
    create_error = GetLastError();

    if (!QueryFullProcessImageNameW(process_information->hProcess, 0, image_path, &image_path_len)) {
        failure_error = GetLastError();
        hook_child_hint_t child_hint = (hook_child_hint_t)discord_proxy_hook_classify_child_hint(
            application_name,
            command_line);
        if (child_hint != HOOK_CHILD_HINT_OTHER) {
            debug_log_format(
                "child image query failed error=%lu hint=%d; blocking possibly unmanaged Discord child",
                failure_error,
                (int)child_hint);
            fail_created_process(process_information, failure_error);
            return FALSE;
        }
        debug_log_format("child image query failed error=%lu; explicit helper allowed", failure_error);
        if (!caller_requested_suspended && ResumeThread(process_information->hThread) == (DWORD)-1) {
            failure_error = GetLastError();
            fail_created_process(process_information, failure_error);
            return FALSE;
        }
        SetLastError(create_error);
        return TRUE;
    }

    child_classification = classify_managed_discord_child(image_path, app_dir, HOOK_PATH_MAX);
    if (child_classification < 0) {
        failure_error = GetLastError();
        fail_created_process(process_information, failure_error);
        return FALSE;
    }
    if (child_classification > 0) {
        BOOL reconciled;
        AcquireSRWLockExclusive(&g_reconcile_lock);
        reconciled = reconcile_child_app(app_dir);
        failure_error = reconciled ? ERROR_SUCCESS : GetLastError();
        ReleaseSRWLockExclusive(&g_reconcile_lock);
        if (!reconciled) {
            debug_log_format("hook propagation failed path=%ls error=%lu", app_dir, failure_error);
            fail_created_process(process_information, failure_error);
            return FALSE;
        }
    }

    if (!caller_requested_suspended && ResumeThread(process_information->hThread) == (DWORD)-1) {
        failure_error = GetLastError();
        fail_created_process(process_information, failure_error);
        return FALSE;
    }

    SetLastError(create_error);
    return TRUE;
}

static BOOL import_name_matches(HMODULE module, PIMAGE_THUNK_DATA original_thunk, LPCSTR target_name) {
    PIMAGE_IMPORT_BY_NAME import_name;

    if (original_thunk == NULL || IMAGE_SNAP_BY_ORDINAL(original_thunk->u1.Ordinal)) {
        return FALSE;
    }

    import_name = (PIMAGE_IMPORT_BY_NAME)((BYTE*)module + original_thunk->u1.AddressOfData);
    return lstrcmpiA((LPCSTR)import_name->Name, target_name) == 0;
}

static patch_result_t patch_thunk(PIMAGE_THUNK_DATA thunk, FARPROC replacement) {
    DWORD old_protect = 0;
    DWORD ignored_protect = 0;
    FARPROC* slot = (FARPROC*)&thunk->u1.Function;

    if (*slot == replacement) {
        return PATCH_RESULT_ALREADY_PATCHED;
    }

    if (!VirtualProtect(slot, sizeof(FARPROC), PAGE_READWRITE, &old_protect)) {
        return PATCH_RESULT_FAILED;
    }

    *slot = replacement;
    if (!VirtualProtect(slot, sizeof(FARPROC), old_protect, &ignored_protect) ||
        !FlushInstructionCache(GetCurrentProcess(), slot, sizeof(FARPROC))) {
        return PATCH_RESULT_FAILED;
    }
    return PATCH_RESULT_PATCHED;
}

static const import_patch_t* find_patch(HMODULE module, LPCSTR library, PIMAGE_THUNK_DATA original_thunk, PIMAGE_THUNK_DATA thunk) {
    static const import_patch_t patches[] = {
        {"kernel32.dll", "GetEnvironmentVariableW", (FARPROC)GetEnvironmentVariableW, (FARPROC)hook_get_environment_variable_w, PATCH_GET_ENVIRONMENT},
        {"ws2_32.dll", "connect", (FARPROC)connect, (FARPROC)hook_connect, PATCH_CONNECT},
        {"ws2_32.dll", "WSAConnect", (FARPROC)WSAConnect, (FARPROC)hook_wsa_connect, PATCH_WSA_CONNECT},
        {"ws2_32.dll", "send", (FARPROC)send, (FARPROC)hook_send, PATCH_SEND},
        {"ws2_32.dll", "WSASend", (FARPROC)WSASend, (FARPROC)hook_wsa_send, PATCH_WSA_SEND},
        {"ws2_32.dll", "getaddrinfo", (FARPROC)getaddrinfo, (FARPROC)hook_getaddrinfo, PATCH_GETADDRINFO},
        {"ws2_32.dll", "closesocket", (FARPROC)closesocket, (FARPROC)hook_closesocket, PATCH_CLOSESOCKET},
        {"kernel32.dll", "CreateProcessW", (FARPROC)CreateProcessW, (FARPROC)hook_create_process_w, PATCH_CREATE_PROCESS},
    };

    for (int i = 0; i < (int)(sizeof(patches) / sizeof(patches[0])); i++) {
        if (library != NULL && lstrcmpiA(library, patches[i].library) == 0 &&
            (import_name_matches(module, original_thunk, patches[i].name) ||
            (FARPROC)thunk->u1.Function == patches[i].original ||
            (FARPROC)thunk->u1.Function == patches[i].replacement)) {
            return &patches[i];
        }
    }

    return NULL;
}

static patch_report_t patch_module_imports(HMODULE module) {
    BYTE* base = (BYTE*)module;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    PIMAGE_NT_HEADERS nt;
    IMAGE_DATA_DIRECTORY imports_dir;
    PIMAGE_IMPORT_DESCRIPTOR imports;
    patch_report_t report = {0};

    if (module == NULL || dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return report;
    }

    nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return report;
    }

    imports_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imports_dir.VirtualAddress == 0) {
        return report;
    }

    imports = (PIMAGE_IMPORT_DESCRIPTOR)(base + imports_dir.VirtualAddress);
    for (; imports->Name != 0; imports++) {
        LPCSTR library = (LPCSTR)(base + imports->Name);
        PIMAGE_THUNK_DATA original_thunk;
        PIMAGE_THUNK_DATA thunk;

        if (imports->FirstThunk == 0) {
            continue;
        }

        original_thunk = imports->OriginalFirstThunk != 0
            ? (PIMAGE_THUNK_DATA)(base + imports->OriginalFirstThunk)
            : NULL;
        thunk = (PIMAGE_THUNK_DATA)(base + imports->FirstThunk);

        for (; thunk->u1.Function != 0; thunk++) {
            const import_patch_t* patch = find_patch(module, library, original_thunk, thunk);
            if (patch != NULL) {
                patch_result_t result;
                report.seen |= patch->bit;
                result = patch_thunk(thunk, patch->replacement);
                if (result == PATCH_RESULT_PATCHED) {
                    debug_log_format("patched import %s", patch->name);
                }
                if (result == PATCH_RESULT_FAILED) {
                    report.failed |= patch->bit;
                } else {
                    report.applied |= patch->bit;
                }
            }

            if (original_thunk != NULL) {
                original_thunk++;
            }
        }
    }
    return report;
}

static patch_report_t patch_process_imports(void) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    MODULEENTRY32W entry;
    patch_report_t report = {0};

    if (snapshot == INVALID_HANDLE_VALUE) {
        debug_log_format("module snapshot failed error=%lu", GetLastError());
        return report;
    }

    ZeroMemory(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);

    if (Module32FirstW(snapshot, &entry)) {
        do {
            if (module_is_updater_node(&entry)) {
                patch_report_t module_report = patch_module_imports(entry.hModule);
                report.module_found = TRUE;
                report.seen |= module_report.seen;
                report.applied |= module_report.applied;
                report.failed |= module_report.failed;
            }
        } while (Module32NextW(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return report;
}

static BOOL patch_report_is_ready(const patch_report_t* report) {
    return report != NULL && report->module_found && report->failed == 0 &&
        (report->applied & PATCH_CONNECT_ANY) != 0 &&
        (report->applied & PATCH_SEND_ANY) != 0 &&
        (report->applied & PATCH_GETADDRINFO) != 0 &&
        (report->applied & PATCH_CLOSESOCKET) != 0 &&
        (report->applied & PATCH_CREATE_PROCESS) != 0;
}

static BOOL write_hook_status(LPCSTR state, const patch_report_t* report, DWORD error) {
    wchar_t file_name[128];
    wchar_t status_path[HOOK_PATH_MAX];
    wchar_t temporary_path[HOOK_PATH_MAX];
    char run_id[512];
    char contents[1024];
    HANDLE file = INVALID_HANDLE_VALUE;
    DWORD failure_error = ERROR_SUCCESS;
    DWORD written = 0;
    int run_id_len;
    int contents_len;

    if (state == NULL || report == NULL ||
        swprintf_s(file_name, 128, L"%ls%lu.status", HOOK_STATUS_PREFIX, GetCurrentProcessId()) < 0 ||
        !module_sibling_path(file_name, status_path, HOOK_PATH_MAX)) {
        return FALSE;
    }
    run_id_len = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        g_run_id,
        -1,
        run_id,
        (int)sizeof(run_id),
        NULL,
        NULL);
    if (run_id_len <= 0) {
        return FALSE;
    }
    contents_len = snprintf(
        contents,
        sizeof(contents),
        "[Status]\r\nSchema=2\r\nRunId=%s\r\nRole=UpdaterHost\r\nState=%s\r\nSeen=0x%08lx\r\nApplied=0x%08lx\r\nFailed=0x%08lx\r\nError=%lu\r\n",
        run_id,
        state,
        (unsigned long)report->seen,
        (unsigned long)report->applied,
        (unsigned long)report->failed,
        (unsigned long)error);
    if (contents_len <= 0 || contents_len >= (int)sizeof(contents)) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    if (swprintf_s(
            temporary_path,
            HOOK_PATH_MAX,
            L"%ls.%lu.%lu.tmp",
            status_path,
            GetCurrentProcessId(),
            GetCurrentThreadId()) < 0) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    file = CreateFileW(
        temporary_path,
        GENERIC_WRITE,
        FILE_SHARE_READ,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return FALSE;
    }

    if (!WriteFile(file, contents, (DWORD)contents_len, &written, NULL)) {
        failure_error = GetLastError();
    } else if (written != (DWORD)contents_len) {
        failure_error = ERROR_WRITE_FAULT;
    } else if (!FlushFileBuffers(file)) {
        failure_error = GetLastError();
    }
    CloseHandle(file);

    if (failure_error == ERROR_SUCCESS &&
        !MoveFileExW(
            temporary_path,
            status_path,
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        failure_error = GetLastError();
    }
    if (failure_error != ERROR_SUCCESS) {
        DeleteFileW(temporary_path);
        SetLastError(failure_error);
        return FALSE;
    }
    return TRUE;
}

static DWORD fail_hook_process(const patch_report_t* report, DWORD error, LPCSTR reason) {
    if (error == ERROR_SUCCESS) {
        error = ERROR_GEN_FAILURE;
    }
    debug_log_format("%s error=%lu; terminating process", reason, error);
    write_hook_status("Failed", report, error);
    if (!TerminateProcess(GetCurrentProcess(), error)) {
        ExitProcess(error);
    }
    return error;
}

static DWORD deadline_sleep_interval(ULONGLONG deadline) {
    ULONGLONG now = GetTickCount64();
    ULONGLONG remaining;

    if (now >= deadline) {
        return 0;
    }
    remaining = deadline - now;
    return remaining < HOOK_POLL_INTERVAL_MS ? (DWORD)remaining : HOOK_POLL_INTERVAL_MS;
}

static DWORD WINAPI patch_thread_proc(LPVOID parameter) {
    HMODULE pinned_module = NULL;
    patch_report_t empty_report = {0};
    patch_report_t last_report = {0};
    hook_startup_state_t startup_state;
    ULONGLONG deadline;
    DWORD ready_observations = 0;
    DWORD error;
    (void)parameter;

    startup_state = (hook_startup_state_t)discord_proxy_hook_prepare_startup(
        GetCommandLineW(),
        &error);
    if (startup_state == HOOK_STARTUP_BYPASS) {
        return ERROR_SUCCESS;
    }
    if (startup_state == HOOK_STARTUP_INVALID) {
        return fail_hook_process(&empty_report, error, "hook startup validation failed");
    }

    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            (LPCWSTR)&g_module,
            &pinned_module)) {
        error = GetLastError();
        return fail_hook_process(&empty_report, error, "hook module pin failed");
    }
    if (!initialize_install_paths()) {
        error = GetLastError();
        return fail_hook_process(&empty_report, error, "hook install root validation failed");
    }
    if (!write_hook_status("Starting", &empty_report, ERROR_SUCCESS)) {
        error = GetLastError();
        if (error == ERROR_SUCCESS) {
            error = ERROR_WRITE_FAULT;
        }
        return fail_hook_process(&empty_report, error, "Starting hook status commit failed");
    }
    debug_log_format("hook runtime initialized marker=%s", g_binary_owner_marker);
    deadline = GetTickCount64() + HOOK_STARTUP_TIMEOUT_MS;

    InitializeCriticalSection(&g_socket_lock);
    g_socket_lock_ready = TRUE;
    for (int i = 0; i < SOCKET_TRACK_MAX; i++) {
        g_socket_items[i].socket = INVALID_SOCKET;
    }

    for (;;) {
        patch_report_t report = patch_process_imports();
        last_report = report;
        if (report.module_found) {
            if (report.failed != 0) {
                debug_log_format(
                    "required patch set incomplete seen=0x%08lx applied=0x%08lx failed=0x%08lx",
                    (unsigned long)report.seen,
                    (unsigned long)report.applied,
                    (unsigned long)report.failed);
                return fail_hook_process(&report, ERROR_WRITE_FAULT, "required hook patch failed");
            }

            if (patch_report_is_ready(&report)) {
                ready_observations++;
            } else {
                ready_observations = 0;
            }

            if (ready_observations >= 2) {
                for (;;) {
                    DWORD sleep_interval;

                    if (write_hook_status("Ready", &report, ERROR_SUCCESS)) {
                        return ERROR_SUCCESS;
                    }
                    error = GetLastError();
                    if (error == ERROR_SUCCESS) {
                        error = ERROR_WRITE_FAULT;
                    }
                    sleep_interval = deadline_sleep_interval(deadline);
                    if (sleep_interval == 0) {
                        return fail_hook_process(&report, error, "Ready hook status commit timed out");
                    }
                    Sleep(sleep_interval);
                }
            }
        } else {
            ready_observations = 0;
        }

        {
            DWORD sleep_interval = deadline_sleep_interval(deadline);
            if (sleep_interval == 0) {
                error = last_report.module_found ? ERROR_PROC_NOT_FOUND : ERROR_TIMEOUT;
                return fail_hook_process(&last_report, error, "required hook readiness timed out");
            }
            Sleep(sleep_interval);
        }
    }
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)reserved;

    if (reason == DLL_PROCESS_ATTACH) {
        HANDLE thread;

        g_module = instance;
        DisableThreadLibraryCalls(instance);
        thread = CreateThread(NULL, 0, patch_thread_proc, NULL, 0, NULL);
        if (thread == NULL) {
            return FALSE;
        }
        CloseHandle(thread);
    }

    return TRUE;
}
