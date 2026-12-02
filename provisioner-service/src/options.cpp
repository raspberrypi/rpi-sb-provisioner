#include <string_view>
#include <fstream>
#include <filesystem>
#include <sstream>
#include <regex>
#include <set>
#include <algorithm>
#include <mutex>

#include "include/options.h"
#include <drogon/HttpAppFramework.h>
#include "utils.h"
#include "include/audit.h"
#include "include/auth.h"
#include "include/schema_validator.h"
#include "keywrap.h"
#include "keyregistry.h"
#include "osimage.h"
#include <openssl/crypto.h>
#include <systemd/sd-bus.h>
#include <cstring>

namespace {
    // Written by rpi-sb-station-bootloader-update.sh.
    const char* const STATION_UPDATE_STATUS = "/run/rpi-sb-provisioner/station-bootloader-update.status";
}

namespace provisioner {
    namespace {
        const std::string OPTIONS_PATH = "/options";

        // Function to remove contents of a directory
        void removeDirectoryContents(const std::string& dirPath) {
            try {
                for (const auto& entry : std::filesystem::directory_iterator(dirPath)) {
                    if (std::filesystem::is_directory(entry.path()) && !std::filesystem::is_symlink(entry.path())) {
                        removeDirectoryContents(entry.path());
                        std::filesystem::remove(entry.path());
                    } else {
                        std::filesystem::remove(entry.path());
                    }
                }
                LOG_INFO << "Successfully cleared directory contents: " << dirPath;
            } catch (const std::exception& e) {
                LOG_ERROR << "Error removing directory contents: " << e.what();
            }
        }

        // The workdir is emptied as root on every save, so a mistyped path
        // such as /srv/rpi-sb-provisioner would take the images and the
        // manufacturing database with it. Refuse any directory that is, or
        // holds, something that matters.
        bool workdirSafeToClear(const std::string& workdir, std::string& why) {
            namespace fs = std::filesystem;
            std::error_code ec;
            const fs::path dir = fs::canonical(workdir, ec);
            if (ec || !fs::path(workdir).is_absolute()) {
                why = "RPI_SB_WORKDIR must be an existing absolute path";
                return false;
            }

            std::vector<std::string> kept = {
                "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/media", "/mnt",
                "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
                "/srv/rpi-sb-provisioner/images", "/etc/rpi-sb-provisioner",
                "/var/log/rpi-sb-provisioner", "/var/lib/rpi-sb-provisioner",
            };
            for (const char *key : {"RPI_SB_PROVISIONER_MANUFACTURING_DB", "CUSTOMER_KEY_FILE_PEM",
                                    "CUSTOMER_KEY_STORAGE_DIR", "GOLD_MASTER_OS_FILE"}) {
                if (auto v = utils::getConfigValue(key); v && !v->empty()) kept.push_back(*v);
            }
            std::ifstream passwd("/etc/passwd");
            for (std::string line; std::getline(passwd, line);) {
                std::vector<std::string> f;
                std::stringstream ss(line);
                for (std::string part; std::getline(ss, part, ':');) f.push_back(part);
                if (f.size() >= 6 && !f[5].empty()) kept.push_back(f[5]);
            }

            for (const auto &k : kept) {
                const fs::path p = fs::weakly_canonical(k, ec);
                if (ec) continue;
                auto [d, q] = std::mismatch(dir.begin(), dir.end(), p.begin(), p.end());
                if (d == dir.end()) {
                    why = "RPI_SB_WORKDIR " + dir.string() + " holds " + p.string();
                    return false;
                }
            }
            return true;
        }

        bool clearWorkdirContents(const std::string& workdir, const std::string& username) {
            std::string why;
            if (!workdirSafeToClear(workdir, why)) {
                LOG_ERROR << "Not clearing the workdir: " << why;
                AuditLog::logFileSystemAccess("DELETE_CONTENTS", workdir, false, username, why);
                return false;
            }
            removeDirectoryContents(workdir);
            return true;
        }

        void invalidateWorkdirCache(const std::string& reason, const std::string& username) {
            auto workdirValue = utils::getConfigValue("RPI_SB_WORKDIR");
            std::string workdir = workdirValue ? *workdirValue : "";
            if (workdir.empty()) {
                return;
            }
            if (std::filesystem::exists(workdir) && std::filesystem::is_directory(workdir)) {
                LOG_INFO << "Customer key changed - removing contents of RPI_SB_WORKDIR at " << workdir;
                AuditLog::logFileSystemAccess("DELETE_CONTENTS", workdir, true, username, reason);
                clearWorkdirContents(workdir, username);
            } else {
                LOG_WARN << "RPI_SB_WORKDIR path does not exist or is not a directory: " << workdir;
            }
        }

        struct WorkdirHold {
            std::unique_lock<std::mutex> turn;
            std::vector<osimage::ImageLock> runs;
        };

        // A change that empties RPI_SB_WORKDIR would delete the files a run is
        // provisioning from. Each run holds its OS image's lock until it exits
        // (hold_gold_master_os), so hold them all: answer 409 if any is held,
        // otherwise keep new runs waiting until the change is made. Changes
        // take turns, or one would take another's hold for a run.
        std::optional<WorkdirHold> holdWorkdirFromRuns(
                const HttpRequestPtr &req, const std::function<void(const HttpResponsePtr &)> &callback) {
            auto workdir = utils::getConfigValue("RPI_SB_WORKDIR");
            if (!workdir || workdir->empty()) return WorkdirHold{};
            static std::mutex changes;
            WorkdirHold held{std::unique_lock<std::mutex>(changes), {}};
            std::error_code ec;
            for (const auto &entry : std::filesystem::directory_iterator(osimage::LOCK_DIR, ec)) {
                if (entry.path().extension() != ".lock") continue;
                std::string why;
                auto lock = osimage::ImageLock::tryExclusive(osimage::LOCK_DIR, entry.path().stem().string(), why);
                if (!lock) {
                    callback(utils::createErrorResponse(
                        req, why, drogon::k409Conflict, "Devices Active", "DEVICES_ACTIVE"));
                    return std::nullopt;
                }
                held.runs.push_back(std::move(*lock));
            }
            return held;
        }
    }

    Options::Options() = default;
    
    Options::~Options() = default;

    void Options::registerHandlers(HttpAppFramework &app) {
        
        app.registerHandler(OPTIONS_PATH + "/get", [&app](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::registerHandlers";
            
            // Add audit log entry for handler access
            AuditLog::logHandlerAccess(req, "/options/get");

            auto configValues = utils::getAllConfigValues();

            auto resp = HttpResponse::newHttpResponse();
            
            // Check if the client accepts HTML
            auto acceptHeader = req->getHeader("Accept");
            if (!acceptHeader.empty() && (acceptHeader.find("text/html") != std::string::npos)) {
                HttpViewData viewData;
                viewData.insert("options", configValues);
                viewData.insert("currentPage", std::string("options"));
                resp = HttpResponse::newHttpViewResponse("options.csp", viewData);
            } else {
                // The Connect token is write-only, like the HSM PIN. Leaving it
                // out, rather than masking it, means a client that writes these
                // settings back cannot replace the token with the mask.
                configValues.erase("RPI_CONNECT_API_KEY");
                Json::Value jsonOptions;
                for (const auto& [key, value] : configValues) {
                    jsonOptions[key] = value;
                }
                resp->setStatusCode(k200OK);
                resp->setContentTypeCode(CT_APPLICATION_JSON);
                resp->setBody(Json::FastWriter().write(jsonOptions));
            }
            
            callback(resp);
        });

        app.registerHandler(OPTIONS_PATH + "/validate", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::validate";
            
            // Add audit log entry for handler access
            AuditLog::logHandlerAccess(req, "/options/validate");

            // SECURITY: Restrict to POST method only
            if (req->getMethod() != HttpMethod::Post) {
                LOG_WARN << "SECURITY: Rejected non-POST request to /options/validate from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed,
                    "Method Not Allowed",
                    "METHOD_NOT_ALLOWED"
                );
                callback(resp);
                return;
            }

            auto body = req->getJsonObject();
            if (!body) {
                LOG_ERROR << "Options::validate: Invalid JSON body";
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Invalid JSON request body",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "INVALID_JSON"
                );
                callback(resp);
                return;
            }

            std::string fieldName = body->get("field", "").asString();
            std::string fieldValue = body->get("value", "").asString();

            if (fieldName.empty()) {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Field name is required",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "MISSING_FIELD_NAME"
                );
                callback(resp);
                return;
            }

            // SECURITY: Dynamic whitelist of allowed configuration field names
            // This prevents arbitrary field name injection and limits validation to known config keys
            // We use the actual configuration file as the source of truth - if a field exists in the
            // config, it's valid for validation. This makes the system self-maintaining.
            auto configValues = utils::getAllConfigValues();
            std::set<std::string> allowedFields;
            for (const auto& [key, value] : configValues) {
                allowedFields.insert(key);
            }

            if (allowedFields.find(fieldName) == allowedFields.end()) {
                LOG_WARN << "SECURITY: Rejected validation request for unknown field: " << fieldName << " from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Unknown configuration field: " + fieldName + ". Field must exist in configuration file.",
                    drogon::k400BadRequest,
                    "Invalid Field",
                    "UNKNOWN_FIELD"
                );
                callback(resp);
                return;
            }

            // SECURITY: Validate and canonicalize file paths to prevent path traversal attacks
            auto validateAndCanonicalizePath = utils::canonicalizeConfigPath;

            Json::Value jsonResponse;
            jsonResponse["valid"] = true;
            jsonResponse["field"] = fieldName;

            // Validate based on field type
            if (fieldName == "CUSTOMER_KEY_FILE_PEM") {
                if (!fieldValue.empty()) {
                    // SECURITY: Canonicalize path to prevent traversal
                    auto canonicalPath = validateAndCanonicalizePath(fieldValue);
                    if (!canonicalPath) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Invalid or unsafe file path";
                    } else if (!std::filesystem::exists(*canonicalPath)) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Key file does not exist at specified path";
                    } else if (!std::filesystem::is_regular_file(*canonicalPath)) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Path exists but is not a regular file";
                    } else {
                        // Check if file is readable
                        std::ifstream testFile(*canonicalPath);
                        if (!testFile.is_open()) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "File exists but is not readable";
                        }
                    }
                }
            } else if (fieldName == "GOLD_MASTER_OS_FILE") {
                if (fieldValue.empty()) {
                    jsonResponse["valid"] = false;
                    jsonResponse["error"] = "Gold master OS file path is mandatory";
                } else {
                    // SECURITY: Canonicalize path to prevent traversal
                    auto canonicalPath = validateAndCanonicalizePath(fieldValue);
                    if (!canonicalPath) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Invalid or unsafe file path";
                    } else if (!std::filesystem::exists(*canonicalPath)) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Image file or IDP artefact directory does not exist at specified path";
                    } else if (std::filesystem::is_directory(*canonicalPath)) {
                        // Directory: validate as IDP artefact
                        // Check for exactly one .json file
                        int jsonCount = 0;
                        std::string jsonFileName;
                        try {
                            for (const auto& entry : std::filesystem::directory_iterator(*canonicalPath)) {
                                if (entry.is_regular_file() && entry.path().extension() == ".json") {
                                    jsonCount++;
                                    jsonFileName = entry.path().filename().string();
                                }
                            }
                        } catch (const std::exception& e) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = std::string("Cannot read IDP artefact directory: ") + e.what();
                        }

                        if (jsonResponse["valid"].asBool()) {
                            if (jsonCount == 0) {
                                jsonResponse["valid"] = false;
                                jsonResponse["error"] = "IDP artefact directory contains no JSON description file";
                            } else if (jsonCount > 1) {
                                jsonResponse["valid"] = false;
                                jsonResponse["error"] = "IDP artefact directory contains multiple JSON files (expected exactly one)";
                            } else {
                                // JSON exists -- validate it's parseable
                                std::filesystem::path jsonPath = std::filesystem::path(*canonicalPath) / jsonFileName;
                                std::ifstream jsonFile(jsonPath);
                                if (!jsonFile.is_open()) {
                                    jsonResponse["valid"] = false;
                                    jsonResponse["error"] = "Cannot open JSON description file: " + jsonFileName;
                                } else {
                                    Json::Value json;
                                    Json::CharReaderBuilder builder;
                                    std::string errors;
                                    if (!Json::parseFromStream(builder, jsonFile, &json, &errors)) {
                                        jsonResponse["valid"] = false;
                                        jsonResponse["error"] = "JSON description file is not valid JSON: " + errors;
                                    } else {
                                        // Validate against the image.json and provisionmap schemas
                                        auto schemaResult = provisioner::schema::validateImageJsonFull(json);
                                        if (!schemaResult.valid) {
                                            jsonResponse["valid"] = false;
                                            std::string msg = "Image description fails schema validation";
                                            if (!schemaResult.errors.empty()) {
                                                msg += ": " + schemaResult.errors[0].description;
                                            }
                                            jsonResponse["error"] = msg;
                                            jsonResponse["validation_errors"] = schemaResult.errorsToJson();
                                        }

                                        // Check all referenced .simg files exist
                                        std::vector<std::string> missingFiles;
                                        if (json.isMember("layout") && json["layout"].isMember("partitionimages")) {
                                            const auto& pimages = json["layout"]["partitionimages"];
                                            for (const auto& key : pimages.getMemberNames()) {
                                                if (pimages[key].isMember("simage")) {
                                                    std::string simgName = pimages[key]["simage"].asString();
                                                    std::filesystem::path simgPath = std::filesystem::path(*canonicalPath) / simgName;
                                                    if (!std::filesystem::exists(simgPath)) {
                                                        missingFiles.push_back(simgName);
                                                    }
                                                }
                                            }
                                        }
                                        if (!missingFiles.empty()) {
                                            std::string missing;
                                            for (const auto& f : missingFiles) {
                                                if (!missing.empty()) missing += ", ";
                                                missing += f;
                                            }
                                            jsonResponse["valid"] = false;
                                            jsonResponse["error"] = "IDP artefact is incomplete. Missing sparse images: " + missing;
                                        } else {
                                            // Valid IDP artefact
                                            jsonResponse["message"] = "Valid IDP artefact directory (" + jsonFileName + ")";
                                            jsonResponse["is_idp"] = true;
                                        }
                                    }
                                }
                            }
                        }
                    } else if (std::filesystem::is_regular_file(*canonicalPath)) {
                        // Traditional .img file validation
                        std::string ext = std::filesystem::path(*canonicalPath).extension().string();
                        if (ext != ".img") {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "File should have .img extension (uncompressed image)";
                        }
                    } else {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Path exists but is not a regular file or directory";
                    }
                }
            } else if (fieldName == "RPI_SB_WORKDIR") {
                if (!fieldValue.empty()) {
                    // SECURITY: Canonicalize path to prevent traversal
                    auto canonicalPath = validateAndCanonicalizePath(fieldValue);
                    if (!canonicalPath) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Invalid or unsafe directory path";
                    } else if (std::filesystem::exists(*canonicalPath)) {
                        if (!std::filesystem::is_directory(*canonicalPath)) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "Path exists but is not a directory";
                        }
                    } else {
                        // Check if parent directory exists
                        std::filesystem::path path(*canonicalPath);
                        std::filesystem::path parentPath = path.parent_path();
                        if (parentPath.empty()) {
                            parentPath = ".";
                        }
                        if (!std::filesystem::exists(parentPath)) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "Parent directory does not exist";
                        } else if (!std::filesystem::is_directory(parentPath)) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "Parent path exists but is not a directory";
                        }
                    }
                }
            } else if (fieldName == "RPI_SB_PROVISIONER_MANUFACTURING_DB") {
                if (fieldValue.empty()) {
                    jsonResponse["valid"] = false;
                    jsonResponse["error"] = "Manufacturing database path is mandatory";
                } else {
                    // SECURITY: Canonicalize path to prevent traversal
                    auto canonicalPath = validateAndCanonicalizePath(fieldValue);
                    if (!canonicalPath) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Invalid or unsafe file path";
                    } else if (!std::filesystem::exists(*canonicalPath)) {
                        // Check if parent directory exists
                        std::filesystem::path path(*canonicalPath);
                        std::filesystem::path parentPath = path.parent_path();
                        if (parentPath.empty()) {
                            parentPath = ".";
                        }
                        if (!std::filesystem::exists(parentPath)) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "Parent directory does not exist";
                        } else if (!std::filesystem::is_directory(parentPath)) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "Parent path exists but is not a directory";
                        } else {
                            jsonResponse["message"] = "File will be created on save";
                        }
                    } else if (std::filesystem::is_directory(*canonicalPath)) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Path exists but is a directory (expected file path)";
                    }
                }
            } else if (fieldName == "RPI_DEVICE_BOOTLOADER_CONFIG_FILE") {
                if (!fieldValue.empty()) {
                    // SECURITY: Canonicalize path to prevent traversal
                    auto canonicalPath = validateAndCanonicalizePath(fieldValue);
                    if (!canonicalPath) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Invalid or unsafe file path";
                    } else if (!std::filesystem::exists(*canonicalPath)) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Bootloader config file does not exist at specified path";
                    } else if (!std::filesystem::is_regular_file(*canonicalPath)) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Path exists but is not a regular file";
                    }
                }
            } else if (fieldName == "RPI_DEVICE_RETRIEVE_KEYPAIR") {
                if (!fieldValue.empty()) {
                    // SECURITY: Canonicalize path to prevent traversal
                    auto canonicalPath = validateAndCanonicalizePath(fieldValue);
                    if (!canonicalPath) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Invalid or unsafe directory path";
                    } else if (std::filesystem::exists(*canonicalPath)) {
                        if (!std::filesystem::is_directory(*canonicalPath)) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "Path exists but is not a directory";
                        }
                    } else {
                        std::filesystem::path path(*canonicalPath);
                        std::filesystem::path parentPath = path.parent_path();
                        if (parentPath.empty()) {
                            parentPath = ".";
                        }
                        if (!std::filesystem::exists(parentPath)) {
                            jsonResponse["valid"] = false;
                            jsonResponse["error"] = "Parent directory does not exist";
                        } else {
                            jsonResponse["message"] = "Directory will be created if needed";
                        }
                    }
                }
            } else if (fieldName == "RPI_DEVICE_FAMILY") {
                if (fieldValue != "4" && fieldValue != "5" && fieldValue != "2W") {
                    jsonResponse["valid"] = false;
                    jsonResponse["error"] = "Device family must be 4, 5, or 2W";
                }
            } else if (fieldName == "PROVISIONING_STYLE") {
                if (fieldValue != "secure-boot" && fieldValue != "fde-only" && fieldValue != "naked") {
                    jsonResponse["valid"] = false;
                    jsonResponse["error"] = "Provisioning style must be secure-boot, fde-only, or naked";
                }
            } else if (fieldName == "RPI_DEVICE_STORAGE_TYPE") {
                if (fieldValue != "sd" && fieldValue != "emmc" && fieldValue != "nvme") {
                    jsonResponse["valid"] = false;
                    jsonResponse["error"] = "Storage type must be sd, emmc, or nvme";
                }
            } else if (fieldName == "RPI_DEVICE_STORAGE_CIPHER") {
                if (!fieldValue.empty() && fieldValue != "aes-xts-plain64" && fieldValue != "xchacha12,aes-adiantum-plain64") {
                    jsonResponse["valid"] = false;
                    jsonResponse["error"] = "Cipher must be aes-xts-plain64 or xchacha12,aes-adiantum-plain64";
                }
            } else if (fieldName == "CUSTOMER_KEY_PKCS11_NAME") {
                if (!fieldValue.empty()) {
                    // Basic validation for PKCS11 format
                    if (fieldValue.find("pkcs11:") != 0) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "PKCS11 name must start with 'pkcs11:'";
                    } else if (fieldValue.find("object=") == std::string::npos) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "PKCS11 name must include 'object=' parameter";
                    } else if (fieldValue.find("type=private") == std::string::npos) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "PKCS11 name must include 'type=private' parameter";
                    }
                }
            } else if (fieldName == "RPI_DEVICE_RPIBOOT_GPIO") {
                if (!fieldValue.empty()) {
                    // Valid GPIO pins for RPIBOOT on Raspberry Pi 4 family: 2, 4, 5, 6, 7, 8
                    // These GPIOs are high by default and can enable RPIBOOT when pulled low
                    std::set<std::string> validGpioPins = {"2", "4", "5", "6", "7", "8"};
                    if (validGpioPins.find(fieldValue) == validGpioPins.end()) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "GPIO pin must be one of: 2, 4, 5, 6, 7, or 8. GPIO 8 is recommended.";
                    }
                }
            } else if (fieldName == "RPI_CONNECT_API_KEY") {
                if (!fieldValue.empty()) {
                    // Reject values containing whitespace
                    if (fieldValue.find_first_of(" \t\r\n") != std::string::npos) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Management API access token must not contain whitespace";
                    }
                }
            } else if (fieldName == "RPI_SB_PROVISIONER_PUBLIC_DASHBOARD") {
                if (fieldValue != "" && fieldValue != "1") {
                    jsonResponse["valid"] = false;
                    jsonResponse["error"] = "Must be on (1) or off (empty)";
                }
            } else if (fieldName == "RPI_CONNECT_DESCRIPTION") {
                // Any non-empty string is valid; empty is fine (auto-generated description used)
            } else if (fieldName == "RPI_CONNECT_DEVICE_NAME") {
                if (!fieldValue.empty()) {
                    static const std::regex placeholder("\\{[^{}]*\\}");
                    std::string unknown;
                    for (std::sregex_iterator it(fieldValue.begin(), fieldValue.end(), placeholder), end; it != end; ++it) {
                        if (it->str() != "{board}" && it->str() != "{serial}") {
                            unknown = it->str();
                            break;
                        }
                    }
                    if (!unknown.empty()) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Unknown placeholder " + unknown.substr(0, 32) + ": use {board} or {serial}";
                    } else if (fieldValue.find("{serial}") == std::string::npos) {
                        // Without it, the whole batch shares one name: the problem this setting solves.
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Device name must include {serial}, so each device's name is its own";
                    }
                }
            } else if (fieldName == "RPI_CONNECT_TAGS") {
                static const std::regex tag("[a-z0-9_-]{1,30}");
                std::vector<std::string> tags;
                std::stringstream list(fieldValue);
                for (std::string t; std::getline(list, t, ',');) {
                    t.erase(0, t.find_first_not_of(" \t"));
                    t.erase(t.find_last_not_of(" \t") + 1);
                    if (!t.empty()) tags.push_back(t);
                }
                for (const auto& t : tags) {
                    if (!std::regex_match(t, tag)) {
                        jsonResponse["valid"] = false;
                        jsonResponse["error"] = "Tag \"" + t.substr(0, 32) + "\": use up to 30 lowercase letters, digits, - or _";
                        break;
                    }
                }
                if (jsonResponse["valid"].asBool() && std::set<std::string>(tags.begin(), tags.end()).size() > 10) {
                    jsonResponse["valid"] = false;
                    jsonResponse["error"] = "Connect allows at most 10 tags per device";
                }
            }

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        app.registerHandler(OPTIONS_PATH + "/set", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::set";
            
            // Add audit log entry for handler access
            AuditLog::logHandlerAccess(req, "/options/set");

            auto body = req->getJsonObject();
            if (!body) {
                LOG_ERROR << "Options::set: Invalid JSON body";
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Invalid JSON request body",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "INVALID_JSON"
                );
                callback(resp);
                return;
            }
            if (!body->isObject()) {
                callback(provisioner::utils::createErrorResponse(
                    req, "Send the settings as a JSON object", drogon::k400BadRequest,
                    "Invalid Request", "INVALID_JSON"));
                return;
            }
            std::map<std::string, std::string> updates;
            for (const auto &key : body->getMemberNames()) {
                const Json::Value &raw = (*body)[key];
                if (!raw.isString()) {
                    callback(provisioner::utils::createErrorResponse(
                        req, "Refused: " + key.substr(0, 64) + " must be a string", drogon::k400BadRequest,
                        "Invalid Setting", "INVALID_CONFIG_ENTRY"));
                    return;
                }
                const std::string value = raw.asString();
                std::string why;
                if (!utils::isWritableConfigEntry(key, value, why)) {
                    callback(provisioner::utils::createErrorResponse(
                        req, "Refused: " + why, drogon::k400BadRequest,
                        "Invalid Setting", "INVALID_CONFIG_ENTRY"));
                    return;
                }
                // Keys only: values include the Connect API key.
                LOG_INFO << "Options::set: " << key;
                updates[key] = value;
            }

            // Every save empties the workdir below.
            const auto held = holdWorkdirFromRuns(req, callback);
            if (!held) return;

            // Persist atomically under the shared config-write lock. Returns the
            // full merged config, which the side-effect handling below (workdir
            // clear, manufacturing DB creation) needs.
            auto merged = utils::setConfigValues(updates, auth::username(req));
            if (!merged) {
                LOG_ERROR << "Failed to write configuration file";
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Failed to write configuration file",
                    drogon::k500InternalServerError,
                    "Config Error",
                    "CONFIG_WRITE_ERROR"
                );
                callback(resp);
                return;
            }
            std::map<std::string, std::string> existing_options = std::move(*merged);

            // Check if RPI_SB_WORKDIR is set, and if so, clear its contents
            auto workdirValue = utils::getConfigValue("RPI_SB_WORKDIR");
            std::string workdir = workdirValue ? *workdirValue : "";
            if (!workdir.empty()) {
                if (std::filesystem::exists(workdir) && std::filesystem::is_directory(workdir)) {
                    LOG_INFO << "Removing contents of RPI_SB_WORKDIR at " << workdir;
                    clearWorkdirContents(workdir, auth::username(req));
                } else {
                    LOG_WARN << "RPI_SB_WORKDIR path does not exist or is not a directory: " << workdir;
                }
            }

            // Check if manufacturing DB path is set and create if needed
            auto mfg_db_path = existing_options.find("RPI_SB_PROVISIONER_MANUFACTURING_DB");
            if (mfg_db_path != existing_options.end()) {
                if (!std::filesystem::exists(mfg_db_path->second)) {
                    std::ofstream mfg_db(mfg_db_path->second);
                    if (!mfg_db.is_open()) {
                        LOG_ERROR << "Failed to create manufacturing DB file at " << mfg_db_path->second;
                        
                        // Log failed file creation to audit log
                        AuditLog::logFileSystemAccess("CREATE", mfg_db_path->second, false, auth::username(req));
                        
                        auto resp = provisioner::utils::createErrorResponse(
                            req,
                            "Failed to create manufacturing database file",
                            drogon::k500InternalServerError,
                            "Database Error",
                            "DB_CREATE_ERROR",
                            "Path: " + mfg_db_path->second
                        );
                        callback(resp);
                        return;
                    }
                    mfg_db.close();
                    
                    // Log successful file creation to audit log
                    AuditLog::logFileSystemAccess("CREATE", mfg_db_path->second, true, auth::username(req));
                    
                    // Set root read-write permissions (0600)
                    try {
                        std::filesystem::permissions(mfg_db_path->second, 
                            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
                        
                        // Log successful permission change to audit log
                        AuditLog::logFileSystemAccess("CHMOD", mfg_db_path->second, true, auth::username(req));
                    } catch (const std::filesystem::filesystem_error& e) {
                        LOG_ERROR << "Failed to set permissions on manufacturing DB file: " << e.what();
                        
                        // Log failed permission change to audit log
                        AuditLog::logFileSystemAccess("CHMOD", mfg_db_path->second, false, auth::username(req), e.what());
                        
                        auto resp = provisioner::utils::createErrorResponse(
                            req,
                            "Failed to set permissions on manufacturing database file",
                            drogon::k500InternalServerError,
                            "Permission Error",
                            "DB_PERMISSION_ERROR",
                            e.what()
                        );
                        callback(resp);
                        return;
                    }
                }
            }

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            callback(resp);
        }, {Post});

        // Add a new endpoint to clear the workdir contents when an image is selected
        app.registerHandler(OPTIONS_PATH + "/clear-workdir", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::clear-workdir";
            
            // Add audit log entry for handler access
            AuditLog::logHandlerAccess(req, "/options/clear-workdir");

            auto workdirValue = utils::getConfigValue("RPI_SB_WORKDIR");
            std::string workdir = workdirValue ? *workdirValue : "";

            // Check if workdir was found
            if (workdir.empty()) {
                LOG_INFO << "RPI_SB_WORKDIR not set in configuration";
                auto resp = HttpResponse::newHttpResponse();
                resp->setStatusCode(k200OK);
                callback(resp);
                return;
            }

            LOG_INFO << "Clearing contents of RPI_SB_WORKDIR: " << workdir;

            const auto held = holdWorkdirFromRuns(req, callback);
            if (!held) return;

            if (std::filesystem::exists(workdir)) {
                if (std::filesystem::is_directory(workdir)) {
                    // Log directory deletion to audit log
                    AuditLog::logFileSystemAccess("DELETE_CONTENTS", workdir, true, auth::username(req));

                    if (!clearWorkdirContents(workdir, auth::username(req))) {
                        callback(provisioner::utils::createErrorResponse(
                            req, "Not clearing RPI_SB_WORKDIR: it holds files the provisioner "
                            "needs. Point it at a directory of its own.",
                            drogon::k409Conflict, "Workdir Not Cleared", "WORKDIR_UNSAFE"));
                        return;
                    }
                } else {
                    LOG_WARN << "RPI_SB_WORKDIR exists but is not a directory: " << workdir;
                }
            } else {
                LOG_INFO << "RPI_SB_WORKDIR does not exist: " << workdir << " - considered already cleared";
                // Log skipped operation to audit log
                AuditLog::logFileSystemAccess("SKIP_DELETE_CONTENTS", workdir, true, auth::username(req), "Directory does not exist");
            }
            
            // Return success in all cases
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            callback(resp);
        }, {Post});

        // CSRF token endpoint - returns the token bound to the signed-in session
        app.registerHandler(OPTIONS_PATH + "/csrf-token", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::csrf-token";
            
            Json::Value response;
            response["token"] = auth::csrfToken(req);
            
            auto resp = HttpResponse::newHttpJsonResponse(response);
            resp->setStatusCode(k200OK);
            callback(resp);
        });

        // Firmware list JSON endpoint for inline browser
        app.registerHandler(OPTIONS_PATH + "/firmware/list", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::firmware::list";
            
            AuditLog::logHandlerAccess(req, "/options/firmware/list");

            // SECURITY: Restrict to GET method only
            if (req->getMethod() != HttpMethod::Get) {
                LOG_WARN << "SECURITY: Rejected non-GET request to /options/firmware/list from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "This endpoint only accepts GET requests",
                    drogon::k405MethodNotAllowed,
                    "Method Not Allowed",
                    "METHOD_NOT_ALLOWED"
                );
                callback(resp);
                return;
            }

            auto configValues = utils::getAllConfigValues();
            
            // Get device family from config
            std::string deviceFamily = "";
            auto familyIt = configValues.find("RPI_DEVICE_FAMILY");
            if (familyIt != configValues.end()) {
                deviceFamily = familyIt->second;
            }
            
            std::string chipNumber = utils::getChipNumberForFamily(deviceFamily);
            
            // Get firmware information using the shared helper
            auto firmwareInfoList = utils::scanFirmwareDirectory(deviceFamily);
            
            // Convert to JSON
            Json::Value firmwareList(Json::arrayValue);
            for (const auto& info : firmwareInfoList) {
                Json::Value fw;
                fw["version"] = info.version;
                fw["filename"] = info.filename;
                fw["filepath"] = info.filepath;
                fw["releaseChannel"] = info.releaseChannel;
                Json::Value channels(Json::arrayValue);
                for (const auto& c : info.channels) channels.append(c);
                fw["channels"] = channels;
                fw["size"] = std::to_string(info.size);
                fw["mfgVersion"] = info.mfgVersion;
                firmwareList.append(fw);
            }

            // Get currently selected firmware file
            std::string selectedFirmwareFile = "";
            auto firmwareFileIt = configValues.find("RPI_DEVICE_FIRMWARE_FILE");
            if (firmwareFileIt != configValues.end()) {
                selectedFirmwareFile = firmwareFileIt->second;
            }

            Json::Value jsonResponse;
            jsonResponse["deviceFamily"] = deviceFamily;
            jsonResponse["chipNumber"] = chipNumber;
            jsonResponse["firmwareList"] = firmwareList;
            jsonResponse["selectedFirmwareFile"] = selectedFirmwareFile;
            
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        app.registerHandler(OPTIONS_PATH + "/firmware/set", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::firmware::set - Method: " << req->getMethodString() 
                     << ", Content-Type: " << req->getHeader("Content-Type")
                     << ", Body length: " << req->getBody().length();
            
            AuditLog::logHandlerAccess(req, "/options/firmware/set");

            // SECURITY: Restrict to POST method only
            if (req->getMethod() != HttpMethod::Post) {
                LOG_WARN << "SECURITY: Rejected non-POST request to /options/firmware/set from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed,
                    "Method Not Allowed",
                    "METHOD_NOT_ALLOWED"
                );
                callback(resp);
                return;
            }

            auto body = req->getJsonObject();
            if (!body) {
                // Log more details for debugging
                LOG_ERROR << "Failed to parse JSON body. Content-Type: " << req->getHeader("Content-Type") 
                          << ", Body length: " << req->getBody().length();
                if (req->getBody().length() < 1000) {
                    LOG_ERROR << "Body content: " << req->getBody();
                }
                
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Invalid JSON request body",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "INVALID_JSON"
                );
                callback(resp);
                return;
            }

            std::string selectedFirmware = body->get("firmware_path", "").asString();
            LOG_INFO << "Firmware selection request: " << selectedFirmware;
            
            // Empty path is valid - it means "use default firmware"
            if (!selectedFirmware.empty()) {
                // SECURITY: Validate the firmware path is within the allowed directory
                // Note: /lib/firmware may be a symlink to /usr/lib/firmware, so we need to
                // canonicalize the base path as well for proper comparison
                const std::string allowedFirmwareBaseRaw = "/lib/firmware/raspberrypi/bootloader-";
                std::string allowedFirmwareBase = allowedFirmwareBaseRaw;
                
                // Try to get canonical path of the base directory (minus the trailing "bootloader-")
                try {
                    std::filesystem::path basePath("/lib/firmware/raspberrypi");
                    if (std::filesystem::exists(basePath)) {
                        allowedFirmwareBase = std::filesystem::canonical(basePath).string() + "/bootloader-";
                    }
                } catch (...) {
                    // If canonicalization fails, use the raw path
                }
                
                try {
                    // Canonicalize to prevent path traversal
                    std::filesystem::path firmwarePath(selectedFirmware);
                    std::filesystem::path canonicalPath;
                    
                    if (std::filesystem::exists(firmwarePath)) {
                        canonicalPath = std::filesystem::canonical(firmwarePath);
                    } else {
                        auto resp = provisioner::utils::createErrorResponse(
                            req,
                            "Selected firmware file does not exist",
                            drogon::k400BadRequest,
                            "Invalid Request",
                            "FIRMWARE_NOT_FOUND"
                        );
                        callback(resp);
                        return;
                    }
                    
                    std::string canonicalStr = canonicalPath.string();
                    
                    LOG_DEBUG << "Firmware path validation: canonical=" << canonicalStr << ", allowedBase=" << allowedFirmwareBase;
                    
                    // Verify the path starts with the allowed firmware directory
                    if (canonicalStr.find(allowedFirmwareBase) != 0) {
                        LOG_WARN << "SECURITY: Rejected firmware path outside allowed directory: " << canonicalStr 
                                 << " (expected prefix: " << allowedFirmwareBase << ") from " << AuditLog::getClientIP(req);
                        auto resp = provisioner::utils::createErrorResponse(
                            req,
                            "Firmware path must be within the system firmware directory",
                            drogon::k400BadRequest,
                            "Invalid Path",
                            "INVALID_FIRMWARE_PATH"
                        );
                        callback(resp);
                        return;
                    }
                    
                    // Verify it's a regular file (not a directory or symlink to something else)
                    if (!std::filesystem::is_regular_file(canonicalPath)) {
                        auto resp = provisioner::utils::createErrorResponse(
                            req,
                            "Selected path is not a regular file",
                            drogon::k400BadRequest,
                            "Invalid Request",
                            "NOT_A_FILE"
                        );
                        callback(resp);
                        return;
                    }
                    
                    // Use the canonical path for storage
                    selectedFirmware = canonicalStr;
                    
                } catch (const std::filesystem::filesystem_error& e) {
                    LOG_ERROR << "Filesystem error validating firmware path: " << e.what();
                    auto resp = provisioner::utils::createErrorResponse(
                        req,
                        "Invalid firmware path",
                        drogon::k400BadRequest,
                        "Invalid Request",
                        "INVALID_PATH"
                    );
                    callback(resp);
                    return;
                }
            }

            // The workdir is emptied below.
            const auto held = holdWorkdirFromRuns(req, callback);
            if (!held) return;

            // Update config with the selected firmware path (atomic, locked).
            if (!utils::setConfigValue("RPI_DEVICE_FIRMWARE_FILE", selectedFirmware, auth::username(req))) {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Failed to write configuration file",
                    drogon::k500InternalServerError,
                    "Config Error",
                    "CONFIG_WRITE_ERROR"
                );
                callback(resp);
                return;
            }

            // Mirror /options/set: a firmware change invalidates every cached
            // signed/staged artefact under $RPI_SB_WORKDIR. Without this, the
            // bootstrap script's "secure-bootloader/config.txt exists, skip
            // signing" path at rpi-sb-bootstrap.sh:543 reuses the previously
            // signed EEPROM and the new selection silently never reaches the
            // device.
            {
                auto workdirValue = utils::getConfigValue("RPI_SB_WORKDIR");
                std::string workdir = workdirValue ? *workdirValue : "";
                if (!workdir.empty()) {
                    if (std::filesystem::exists(workdir) && std::filesystem::is_directory(workdir)) {
                        LOG_INFO << "Firmware changed - removing contents of RPI_SB_WORKDIR at " << workdir;
                        AuditLog::logFileSystemAccess("DELETE_CONTENTS", workdir, true, auth::username(req), "firmware selection changed");
                        clearWorkdirContents(workdir, auth::username(req));
                    } else {
                        LOG_WARN << "RPI_SB_WORKDIR path does not exist or is not a directory: " << workdir;
                    }
                }
            }

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            callback(resp);
        });

        app.registerHandler(OPTIONS_PATH + "/firmware/notes/{version}", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, const std::string &version) {
            LOG_INFO << "Options::firmware::notes";
            
            AuditLog::logHandlerAccess(req, "/options/firmware/notes");

            // SECURITY: Restrict to GET method only
            if (req->getMethod() != HttpMethod::Get) {
                LOG_WARN << "SECURITY: Rejected non-GET request to /options/firmware/notes from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "This endpoint only accepts GET requests",
                    drogon::k405MethodNotAllowed,
                    "Method Not Allowed",
                    "METHOD_NOT_ALLOWED"
                );
                callback(resp);
                return;
            }

            LOG_INFO << "Requested version: '" << version << "'";
            
            if (version.empty()) {
                LOG_ERROR << "Version parameter is empty";
                Json::Value errorResponse;
                errorResponse["error"] = "No version specified";
                auto resp = HttpResponse::newHttpResponse();
                resp->setStatusCode(k400BadRequest);
                resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
                resp->setBody(Json::FastWriter().write(errorResponse));
                callback(resp);
                return;
            }

            auto configValues = utils::getAllConfigValues();
            std::string deviceFamily = "";
            auto familyIt = configValues.find("RPI_DEVICE_FAMILY");
            if (familyIt != configValues.end()) {
                deviceFamily = familyIt->second;
            }
            
            LOG_INFO << "Device family from config: '" << deviceFamily << "'";
            
            std::string chipNumber = "";
            if (deviceFamily == "4") {
                chipNumber = "2711";
            } else if (deviceFamily == "5") {
                chipNumber = "2712";
            } else {
                // If no device family is configured, default to 2712 (Pi 5)
                chipNumber = "2712";
                LOG_INFO << "No valid device family configured, defaulting to 2712";
            }
            
            LOG_INFO << "Using chip number: " << chipNumber;
            
            std::string releaseNotes = "";
            if (!chipNumber.empty()) {
                std::string releaseNotesPath = "/lib/firmware/raspberrypi/bootloader-" + chipNumber + "/release-notes.md";
                LOG_INFO << "Looking for release notes at: " << releaseNotesPath << " for version: " << version;
                if (std::filesystem::exists(releaseNotesPath)) {
                    std::ifstream notesFile(releaseNotesPath);
                    if (notesFile.is_open()) {
                        std::string line;
                        bool inVersionSection = false;
                        std::string currentVersion = "";
                        
                        while (std::getline(notesFile, line)) {
                            // Check if this is a version header (format: ## YYYY-MM-DD: Title)
                            std::regex versionHeaderRegex(R"(^##\s*(\d{4}-\d{2}-\d{2}))");
                            std::smatch match;
                            if (std::regex_search(line, match, versionHeaderRegex)) {
                                currentVersion = match[1].str();
                                LOG_INFO << "Found version header: " << currentVersion;
                                if (currentVersion == version) {
                                    LOG_INFO << "Found matching version section for: " << version;
                                    inVersionSection = true;
                                    releaseNotes += line + "\n";
                                } else {
                                    if (inVersionSection) {
                                        // We've reached the next version, stop collecting
                                        LOG_INFO << "Reached next version, stopping collection";
                                        break;
                                    }
                                }
                            } else if (inVersionSection) {
                                // Check if we've reached another version section (starts with ##)
                                if (line.find("##") == 0) {
                                    // This is a new version section, stop collecting
                                    break;
                                }
                                releaseNotes += line + "\n";
                            }
                        }
                        notesFile.close();
                    } else {
                        LOG_ERROR << "Failed to open release notes file: " << releaseNotesPath;
                    }
                } else {
                    LOG_ERROR << "Release notes file does not exist: " << releaseNotesPath;
                }
            } else {
                LOG_ERROR << "Invalid chip number for device family: " << deviceFamily;
            }

            LOG_INFO << "Release notes length: " << releaseNotes.length();
            
            // If we couldn't find any release notes, return an error
            if (releaseNotes.empty()) {
                LOG_ERROR << "No release notes found for version: " << version;
                Json::Value errorResponse;
                errorResponse["error"] = "No release notes found for version " + version;
                auto resp = HttpResponse::newHttpResponse();
                resp->setStatusCode(k404NotFound);
                resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
                resp->setBody(Json::FastWriter().write(errorResponse));
                callback(resp);
                return;
            }
            
            Json::Value jsonResponse;
            jsonResponse["version"] = version;
            jsonResponse["notes"] = releaseNotes;
            
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Key file upload handler
        app.registerHandler(OPTIONS_PATH + "/upload-key", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::upload-key";
            
            AuditLog::logHandlerAccess(req, "/options/upload-key");

            // SECURITY: Restrict to POST method only
            if (req->getMethod() != HttpMethod::Post) {
                LOG_WARN << "SECURITY: Rejected non-POST request to /options/upload-key from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed,
                    "Method Not Allowed",
                    "METHOD_NOT_ALLOWED"
                );
                callback(resp);
                return;
            }

            // Get the uploaded file
            MultiPartParser fileParser;
            if (fileParser.parse(req) != 0) {
                LOG_ERROR << "Failed to parse multipart form data";
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Failed to parse file upload",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "PARSE_ERROR"
                );
                callback(resp);
                return;
            }

            auto &files = fileParser.getFiles();
            if (files.empty()) {
                LOG_ERROR << "No files in upload request";
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "No file provided",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "NO_FILE"
                );
                callback(resp);
                return;
            }

            const auto &file = files[0];
            
            // SECURITY: Validate file size (max 64KB for a key file - generous limit)
            constexpr size_t MAX_KEY_FILE_SIZE = 64 * 1024;
            if (file.fileLength() > MAX_KEY_FILE_SIZE) {
                LOG_WARN << "SECURITY: Rejected oversized key file: " << file.fileLength() << " bytes from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Key file too large. Maximum size is 64KB.",
                    drogon::k400BadRequest,
                    "File Too Large",
                    "FILE_TOO_LARGE"
                );
                callback(resp);
                return;
            }
            
            // SECURITY: Validate file extension when present. Extensionless names
            // (e.g. id_rsa) are accepted if the PEM header check below passes.
            std::string filename = file.getFileName();
            std::filesystem::path filePath(filename);
            std::string ext = filePath.extension().string();
            std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
            
            if (!ext.empty() && ext != ".pem" && ext != ".key") {
                LOG_WARN << "SECURITY: Rejected file with invalid extension: " << ext << " from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Invalid file type. Only .pem and .key files are allowed.",
                    drogon::k400BadRequest,
                    "Invalid File Type",
                    "INVALID_FILE_TYPE"
                );
                callback(resp);
                return;
            }
            
            // SECURITY: Basic content validation - check for PEM header
            std::string_view fileContentView = file.fileContent();
            std::string fileContent(fileContentView.data(), fileContentView.size());
            if (fileContent.find("-----BEGIN") == std::string::npos) {
                LOG_WARN << "SECURITY: Rejected file without PEM header from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "File does not appear to be a valid PEM-encoded key. Expected '-----BEGIN' header.",
                    drogon::k400BadRequest,
                    "Invalid Key Format",
                    "INVALID_KEY_FORMAT"
                );
                callback(resp);
                return;
            }

            // Define the key storage directory
            std::string keyStorageDir = utils::CUSTOMER_KEY_STORAGE_DIR;
            
            // Create the directory if it doesn't exist
            try {
                if (!std::filesystem::exists(keyStorageDir)) {
                    std::filesystem::create_directories(keyStorageDir);
                    // Set restrictive permissions on the keys directory
                    std::filesystem::permissions(keyStorageDir,
                        std::filesystem::perms::owner_all,
                        std::filesystem::perm_options::replace);
                }
            } catch (const std::filesystem::filesystem_error& e) {
                LOG_ERROR << "Failed to create keys directory: " << e.what();
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Failed to create key storage directory",
                    drogon::k500InternalServerError,
                    "Storage Error",
                    "STORAGE_ERROR"
                );
                callback(resp);
                return;
            }

            // Generate a safe filename (sanitize the original name)
            std::string safeFilename = filePath.filename().string();
            // Remove any path components and suspicious characters
            safeFilename.erase(std::remove_if(safeFilename.begin(), safeFilename.end(), 
                [](char c) { return c == '/' || c == '\\' || c == '\0' || c == ':'; }), safeFilename.end());
            
            if (safeFilename.empty()) {
                safeFilename = "customer-key.pem";
            } else if (ext.empty()) {
                // Extensionless uploads (e.g. id_rsa) are stored with a .pem suffix.
                safeFilename += ".pem";
            }

            std::string destPath = keyStorageDir + "/" + safeFilename;

            keyregistry::ensureMigratedFromConfig();
            // An upload makes the key active, as scripts expect. The web page
            // asks for activate=if-none: a key replaces the active one only
            // when an operator chooses it, as an image does.
            bool activate = true;
            if (fileParser.getParameter<std::string>("activate") == "if-none") {
                keyregistry::RegistrySnapshot current;
                activate = !keyregistry::load(current) || current.activeKeyId.empty();
            }
            // Activating empties the workdir below; refuse before the file is
            // saved, which may replace a key already registered.
            std::optional<WorkdirHold> held;
            if (activate) {
                held = holdWorkdirFromRuns(req, callback);
                if (!held) return;
            }

            // Save the file
            try {
                file.saveAs(destPath);
                
                // Set restrictive permissions on the key file (owner read only)
                std::filesystem::permissions(destPath,
                    std::filesystem::perms::owner_read,
                    std::filesystem::perm_options::replace);
                
                AuditLog::logFileSystemAccess("UPLOAD_KEY", destPath, true, auth::username(req));
                
            } catch (const std::exception& e) {
                LOG_ERROR << "Failed to save key file: " << e.what();
                AuditLog::logFileSystemAccess("UPLOAD_KEY", destPath, false, auth::username(req), e.what());
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Failed to save key file",
                    drogon::k500InternalServerError,
                    "Storage Error",
                    "SAVE_ERROR"
                );
                callback(resp);
                return;
            }

            // Parse the key for UI metadata while it is still plaintext on disk.
            auto keyInfo = utils::parseKeyFile(destPath);

            if (!keyInfo.success) {
                std::filesystem::remove(destPath);
                AuditLog::logFileSystemAccess("UPLOAD_KEY", destPath, false, auth::username(req),
                                              keyInfo.errorMessage);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    keyInfo.errorMessage.empty()
                        ? "Uploaded file is not a valid PEM private key"
                        : keyInfo.errorMessage,
                    drogon::k400BadRequest,
                    "Invalid Key Format",
                    "INVALID_KEY_FORMAT"
                );
                callback(resp);
                return;
            }

            // Wrap the private key at rest with the device-bound key, mirroring
            // the PIN. From here the on-disk file holds only AES-256-GCM
            // ciphertext; signing later unwraps it in-memory via the standalone
            // rpi-sb-keyhelper, never re-exposing the key to the shell or disk.
            // On this Pi-only deployment wrapping must succeed - if it cannot,
            // reject the upload rather than leave a plaintext private key.
            if (keyInfo.success) {
                std::ifstream kin(destPath, std::ios::binary);
                std::string raw((std::istreambuf_iterator<char>(kin)),
                                std::istreambuf_iterator<char>());
                kin.close();

                if (!raw.empty() && !provisioner::keywrap::isWrapped(raw)) {
                    // Ask whether this host can wrap at all before trying, so a
                    // station whose OTP key was never programmed is told that --
                    // and told it can be fixed -- instead of receiving a bare
                    // 500 with the reason only in the journal. The check belongs
                    // here rather than only in postinst because an image-built
                    // or `make install`ed host never ran postinst on hardware.
                    const auto deviceKey = provisioner::keywrap::deviceKeyStatus();
                    if (deviceKey.state != provisioner::keywrap::DeviceKeyState::Ok) {
                        if (!raw.empty()) OPENSSL_cleanse(&raw[0], raw.size());
                        std::filesystem::remove(destPath);
                        LOG_ERROR << "Rejecting key upload: " << deviceKey.reason;
                        AuditLog::logFileSystemAccess("WRAP_KEY", destPath, false, auth::username(req),
                                                      "no usable device key");
                        callback(provisioner::utils::createDeviceKeyErrorResponse(
                            req, "store the uploaded signing key", deviceKey));
                        return;
                    }

                    std::string wrapped;
                    if (provisioner::keywrap::wrap(raw, wrapped) &&
                        utils::writeSecretFile(destPath, wrapped)) {
                        if (!raw.empty()) OPENSSL_cleanse(&raw[0], raw.size());
                        AuditLog::logFileSystemAccess("WRAP_KEY", destPath, true, auth::username(req));
                        LOG_INFO << "Customer PEM key wrapped at rest";
                    } else {
                        if (!raw.empty()) OPENSSL_cleanse(&raw[0], raw.size());
                        std::filesystem::remove(destPath);
                        LOG_ERROR << "Failed to device-wrap uploaded key; rejecting upload";
                        AuditLog::logFileSystemAccess("WRAP_KEY", destPath, false, auth::username(req),
                                                      "device wrap failed");
                        auto resp = provisioner::utils::createErrorResponse(
                            req,
                            "Failed to secure the uploaded key (device wrap unavailable)",
                            drogon::k500InternalServerError,
                            "Storage Error",
                            "WRAP_ERROR"
                        );
                        callback(resp);
                        return;
                    }
                }
            }

            const bool keyWrapped = keywrap::isWrapped(
                [&]() {
                    std::ifstream kin(destPath, std::ios::binary);
                    return std::string((std::istreambuf_iterator<char>(kin)),
                                       std::istreambuf_iterator<char>());
                }());

            const auto keyIdOpt = keyregistry::addPemKey(
                destPath, safeFilename, keyInfo, keyWrapped, activate, auth::username(req));
            if (!keyIdOpt) {
                std::filesystem::remove(destPath);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Failed to register uploaded key",
                    drogon::k500InternalServerError,
                    "Registry Error",
                    "REGISTRY_ERROR"
                );
                callback(resp);
                return;
            }

            if (activate) invalidateWorkdirCache("customer key uploaded", auth::username(req));

            // Return success with the path and key metadata (parsed above,
            // before the key was wrapped at rest).
            Json::Value jsonResponse;
            jsonResponse["success"] = true;
            jsonResponse["path"] = destPath;
            jsonResponse["filename"] = safeFilename;
            jsonResponse["keyId"] = *keyIdOpt;
            jsonResponse["activated"] = activate;
            
            // Include key metadata
            jsonResponse["keyInfo"]["algorithm"] = keyInfo.algorithm;
            jsonResponse["keyInfo"]["keySize"] = keyInfo.keySize;
            jsonResponse["keyInfo"]["isPrivateKey"] = keyInfo.isPrivateKey;
            jsonResponse["keyInfo"]["fingerprint"] = keyInfo.fingerprint;
            jsonResponse["keyInfo"]["isFitForPurpose"] = keyInfo.isFitForPurpose;
            jsonResponse["keyInfo"]["statusMessage"] = keyInfo.statusMessage;
            jsonResponse["keyInfo"]["statusLevel"] = keyInfo.statusLevel;
            jsonResponse["keyInfo"]["valid"] = keyInfo.success;
            if (!keyInfo.errorMessage.empty()) {
                jsonResponse["keyInfo"]["errorMessage"] = keyInfo.errorMessage;
            }
            
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Signing key registry (GET) - lists saved PEM and PKCS#11 keys.
        app.registerHandler(OPTIONS_PATH + "/keys", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::keys";
            AuditLog::logHandlerAccess(req, "/options/keys");

            if (req->getMethod() != HttpMethod::Get) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "This endpoint only accepts GET requests",
                    drogon::k405MethodNotAllowed, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                callback(resp);
                return;
            }

            keyregistry::ensureMigratedFromConfig();
            keyregistry::RegistrySnapshot snapshot;
            if (!keyregistry::load(snapshot)) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "Failed to load signing key registry",
                    drogon::k500InternalServerError, "Registry Error", "REGISTRY_LOAD_ERROR");
                callback(resp);
                return;
            }

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(keyregistry::snapshotToJson(snapshot)));
            callback(resp);
        });

        // Activate a saved signing key (POST).
        app.registerHandler(OPTIONS_PATH + "/keys/activate", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::keys/activate";
            AuditLog::logHandlerAccess(req, "/options/keys/activate");

            if (req->getMethod() != HttpMethod::Post) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                callback(resp);
                return;
            }

            auto jsonBody = req->getJsonObject();
            if (!jsonBody || !jsonBody->isMember("id")) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "Request must contain 'id'",
                    drogon::k400BadRequest, "Invalid Request", "MISSING_KEY_ID");
                callback(resp);
                return;
            }

            const std::string id = (*jsonBody)["id"].asString();
            // A changed key empties the workdir below.
            const auto held = holdWorkdirFromRuns(req, callback);
            if (!held) return;
            std::string errorOut;
            const bool fingerprintChanged = keyregistry::activateKey(id, errorOut, auth::username(req));
            if (!errorOut.empty()) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, errorOut, drogon::k400BadRequest, "Activation Failed", "KEY_ACTIVATE_FAILED");
                callback(resp);
                return;
            }

            if (fingerprintChanged) {
                invalidateWorkdirCache("signing key activated", auth::username(req));
            }

            Json::Value jsonResponse;
            jsonResponse["success"] = true;
            jsonResponse["activeKeyId"] = id;
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Remove a saved signing key (POST).
        app.registerHandler(OPTIONS_PATH + "/keys/remove", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::keys/remove";
            AuditLog::logHandlerAccess(req, "/options/keys/remove");

            if (req->getMethod() != HttpMethod::Post) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                callback(resp);
                return;
            }

            auto jsonBody = req->getJsonObject();
            if (!jsonBody || !jsonBody->isMember("id")) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "Request must contain 'id'",
                    drogon::k400BadRequest, "Invalid Request", "MISSING_KEY_ID");
                callback(resp);
                return;
            }

            std::string errorOut;
            if (!keyregistry::removeKey((*jsonBody)["id"].asString(), errorOut, auth::username(req))) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, errorOut, drogon::k400BadRequest, "Remove Failed", "KEY_REMOVE_FAILED");
                callback(resp);
                return;
            }

            Json::Value jsonResponse;
            jsonResponse["success"] = true;
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Register a PKCS#11 key in the saved-key registry (POST).
        app.registerHandler(OPTIONS_PATH + "/keys/register-pkcs11", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::keys/register-pkcs11";
            AuditLog::logHandlerAccess(req, "/options/keys/register-pkcs11");

            if (req->getMethod() != HttpMethod::Post) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                callback(resp);
                return;
            }

            auto jsonBody = req->getJsonObject();
            if (!jsonBody || !jsonBody->isMember("uri")) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "Request must contain 'uri'",
                    drogon::k400BadRequest, "Invalid Request", "MISSING_PKCS11_URI");
                callback(resp);
                return;
            }

            const std::string uri = (*jsonBody)["uri"].asString();
            const bool activate = !jsonBody->isMember("activate") || (*jsonBody)["activate"].asBool();
            std::string label = jsonBody->isMember("label") ? (*jsonBody)["label"].asString() : "";
            if (label.empty()) {
                label = uri;
            }

            std::string pin;
            if (jsonBody->isMember("pin")) {
                pin = (*jsonBody)["pin"].asString();
            }

            auto keyInfo = utils::parsePkcs11Key(uri, pin);
            if (!keyInfo.success) {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    keyInfo.errorMessage.empty() ? "Invalid PKCS#11 key" : keyInfo.errorMessage,
                    drogon::k400BadRequest, "Invalid Key", "INVALID_PKCS11_KEY");
                callback(resp);
                return;
            }

            keyregistry::ensureMigratedFromConfig();
            const auto prevFp = [&]() -> std::optional<std::string> {
                keyregistry::RegistrySnapshot snap;
                if (!keyregistry::load(snap)) return std::nullopt;
                if (auto active = keyregistry::findActive(snap)) return active->fingerprint;
                return std::nullopt;
            }();

            // Activating another key empties the workdir below.
            std::optional<WorkdirHold> held;
            if (activate) {
                held = holdWorkdirFromRuns(req, callback);
                if (!held) return;
            }
            const auto keyIdOpt = keyregistry::addPkcs11Key(uri, label, keyInfo, activate, auth::username(req));
            if (!keyIdOpt) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "Failed to register PKCS#11 key",
                    drogon::k500InternalServerError, "Registry Error", "REGISTRY_ERROR");
                callback(resp);
                return;
            }

            if (activate && prevFp && *prevFp != keyInfo.fingerprint) {
                invalidateWorkdirCache("PKCS#11 key activated", auth::username(req));
            }

            Json::Value jsonResponse;
            jsonResponse["success"] = true;
            jsonResponse["keyId"] = *keyIdOpt;
            jsonResponse["keyInfo"]["algorithm"] = keyInfo.algorithm;
            jsonResponse["keyInfo"]["keySize"] = keyInfo.keySize;
            jsonResponse["keyInfo"]["fingerprint"] = keyInfo.fingerprint;
            jsonResponse["keyInfo"]["isFitForPurpose"] = keyInfo.isFitForPurpose;
            jsonResponse["keyInfo"]["statusMessage"] = keyInfo.statusMessage;
            jsonResponse["keyInfo"]["statusLevel"] = keyInfo.statusLevel;
            jsonResponse["keyInfo"]["valid"] = keyInfo.success;

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Device-wrap a saved PEM key at rest (POST).
        app.registerHandler(OPTIONS_PATH + "/keys/wrap", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::keys/wrap";
            AuditLog::logHandlerAccess(req, "/options/keys/wrap");

            if (req->getMethod() != HttpMethod::Post) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                callback(resp);
                return;
            }

            auto jsonBody = req->getJsonObject();
            if (!jsonBody || !jsonBody->isMember("id")) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "Request must contain 'id'",
                    drogon::k400BadRequest, "Invalid Request", "MISSING_KEY_ID");
                callback(resp);
                return;
            }

            keyregistry::RegistrySnapshot snap;
            if (!keyregistry::load(snap)) {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "Failed to load key registry",
                    drogon::k500InternalServerError, "Registry Error", "REGISTRY_LOAD_ERROR");
                callback(resp);
                return;
            }

            const std::string id = (*jsonBody)["id"].asString();
            auto keyOpt = keyregistry::findById(snap, id);
            if (!keyOpt || keyOpt->type != "pem") {
                auto resp = provisioner::utils::createErrorResponse(
                    req, "PEM key not found",
                    drogon::k404NotFound, "Not Found", "KEY_NOT_FOUND");
                callback(resp);
                return;
            }

            // Classify the host before touching the key, for the same reason
            // as the upload path: a blank OTP slot is the one failure here an
            // operator can fix, and it is indistinguishable from any other
            // wrapping failure once it has been flattened into a bool.
            const auto deviceKey = keywrap::deviceKeyStatus();
            if (deviceKey.state != keywrap::DeviceKeyState::Ok) {
                LOG_ERROR << "Rejecting key wrap: " << deviceKey.reason;
                AuditLog::logFileSystemAccess("WRAP_KEY", keyOpt->path, false, auth::username(req),
                                              "no usable device key");
                callback(provisioner::utils::createDeviceKeyErrorResponse(
                    req, "encrypt the signing key at rest", deviceKey));
                return;
            }

            if (!utils::wrapFileInPlace(keyOpt->path, auth::username(req))) {
                Json::Value jsonResponse;
                jsonResponse["success"] = false;
                jsonResponse["error"] = "Could not encrypt key at rest on this device.";
                auto resp = HttpResponse::newHttpResponse();
                resp->setStatusCode(k500InternalServerError);
                resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
                resp->setBody(Json::FastWriter().write(jsonResponse));
                callback(resp);
                return;
            }

            std::string refreshErr;
            keyregistry::refreshKeyMetadata(id, refreshErr);

            Json::Value jsonResponse;
            jsonResponse["success"] = true;
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Key validation handler (for PKCS#11 and PEM validation)
        app.registerHandler(OPTIONS_PATH + "/validate-key", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::validate-key";
            
            AuditLog::logHandlerAccess(req, "/options/validate-key");

            // SECURITY: Restrict to POST method only
            if (req->getMethod() != HttpMethod::Post) {
                LOG_WARN << "SECURITY: Rejected non-POST request to /options/validate-key from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed,
                    "Method Not Allowed",
                    "METHOD_NOT_ALLOWED"
                );
                callback(resp);
                return;
            }

            // Parse JSON body
            auto jsonBody = req->getJsonObject();
            if (!jsonBody) {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Invalid JSON body",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "INVALID_JSON"
                );
                callback(resp);
                return;
            }

            utils::KeyInfo keyInfo;
            std::string keyType;

            // Check if validating PKCS#11 or PEM
            if (jsonBody->isMember("uri")) {
                // PKCS#11 validation
                std::string uri = (*jsonBody)["uri"].asString();
                
                // Basic URI format validation
                if (uri.find("pkcs11:") != 0) {
                    auto resp = provisioner::utils::createErrorResponse(
                        req,
                        "Invalid PKCS#11 URI format. Must start with 'pkcs11:'",
                        drogon::k400BadRequest,
                        "Invalid URI",
                        "INVALID_PKCS11_URI"
                    );
                    callback(resp);
                    return;
                }
                
                // Get optional PIN for validation (if provided)
                std::string pin;
                if (jsonBody->isMember("pin")) {
                    pin = (*jsonBody)["pin"].asString();
                }
                
                keyInfo = utils::parsePkcs11Key(uri, pin);
                keyType = "pkcs11";
                
            } else if (jsonBody->isMember("path")) {
                // PEM file validation
                std::string path = (*jsonBody)["path"].asString();

                const auto canonicalPath = utils::canonicalizeConfigPath(path);
                if (!canonicalPath) {
                    LOG_WARN << "SECURITY: Rejected invalid key path: " << path;
                    auto resp = provisioner::utils::createErrorResponse(
                        req,
                        "Invalid key path",
                        drogon::k400BadRequest,
                        "Invalid Path",
                        "INVALID_KEY_PATH"
                    );
                    callback(resp);
                    return;
                }

                if (!utils::isAllowedCustomerKeyPath(*canonicalPath)) {
                    LOG_WARN << "SECURITY: Rejected key path outside allowed locations: "
                             << *canonicalPath;
                    auto resp = provisioner::utils::createErrorResponse(
                        req,
                        "Invalid key path",
                        drogon::k400BadRequest,
                        "Invalid Path",
                        "INVALID_KEY_PATH"
                    );
                    callback(resp);
                    return;
                }

                keyInfo = utils::parseKeyFile(*canonicalPath);
                keyType = "pem";
                
            } else {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Request must contain either 'uri' (for PKCS#11) or 'path' (for PEM)",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "MISSING_KEY_IDENTIFIER"
                );
                callback(resp);
                return;
            }

            // Build response
            Json::Value jsonResponse;
            jsonResponse["keyType"] = keyType;
            jsonResponse["keyInfo"]["algorithm"] = keyInfo.algorithm;
            jsonResponse["keyInfo"]["keySize"] = keyInfo.keySize;
            jsonResponse["keyInfo"]["isPrivateKey"] = keyInfo.isPrivateKey;
            jsonResponse["keyInfo"]["fingerprint"] = keyInfo.fingerprint;
            jsonResponse["keyInfo"]["isFitForPurpose"] = keyInfo.isFitForPurpose;
            jsonResponse["keyInfo"]["statusMessage"] = keyInfo.statusMessage;
            jsonResponse["keyInfo"]["statusLevel"] = keyInfo.statusLevel;
            jsonResponse["keyInfo"]["valid"] = keyInfo.success;
            if (!keyInfo.errorMessage.empty()) {
                jsonResponse["keyInfo"]["errorMessage"] = keyInfo.errorMessage;
            }
            
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // PKCS#11 PIN status endpoint (GET) - returns whether PIN is configured, never the PIN itself
        app.registerHandler(OPTIONS_PATH + "/pkcs11-pin-status", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::pkcs11-pin-status";
            
            AuditLog::logHandlerAccess(req, "/options/pkcs11-pin-status");

            Json::Value jsonResponse;
            jsonResponse["configured"] = utils::isPkcs11PinConfigured();
            // SECURITY: Never return the actual PIN value

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Signing material status endpoint (GET) - reports whether the
        // provisioning scripts would find a usable signing key, so the UI can
        // withhold controls that cannot succeed without one (boot package
        // generation signs boot.img). Never returns any key material.
        app.registerHandler(OPTIONS_PATH + "/signing-status", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::signing-status";

            AuditLog::logHandlerAccess(req, "/options/signing-status");

            const auto signing = utils::describeSigningMaterial();

            Json::Value jsonResponse;
            jsonResponse["available"] = signing.available;
            jsonResponse["mode"] = signing.mode;
            if (!signing.reason.empty()) {
                jsonResponse["reason"] = signing.reason;
            }

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Device key status endpoint (GET) - reports whether this host can
        // encrypt secrets at rest at all, and if not, whether an operator can
        // fix it. Drives the warning banner and the provisioning control.
        //
        // This is the question postinst's bootstrap was supposed to have
        // settled at install time. It cannot have, for any host built from an
        // image (postinst runs in the build chroot, where the firmware crypto
        // service is unreachable) or installed with `make install` (postinst
        // never runs at all), so the UI asks it directly.
        app.registerHandler(OPTIONS_PATH + "/device-key-status", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::device-key-status";

            AuditLog::logHandlerAccess(req, "/options/device-key-status");

            const auto status = keywrap::deviceKeyStatus();

            Json::Value jsonResponse;
            jsonResponse["available"] = status.state == keywrap::DeviceKeyState::Ok;
            jsonResponse["state"] = keywrap::stateName(status.state);
            // Only a blank slot can be programmed; every other failure is a
            // property of the host that no action here would change.
            jsonResponse["can_provision"] = status.state == keywrap::DeviceKeyState::Blank;
            jsonResponse["can_update_bootloader"] = status.bootloaderUpdateMayHelp;
            jsonResponse["device_unique"] = status.deviceUnique;
            if (status.keyId >= 0) jsonResponse["key_id"] = status.keyId;
            if (!status.reason.empty()) jsonResponse["reason"] = status.reason;
            if (!status.remedy.empty()) jsonResponse["remedy"] = status.remedy;

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Device key provisioning endpoint (POST) - generates this host's OTP
        // key, ONLY on explicit user consent from the UI.
        //
        // THIS BURNS OTP AND CANNOT BE UNDONE. On a BCM2712 there is exactly one
        // key slot and it is the device-unique slot, so there is no scratch slot
        // to prefer and no way back. It is deliberately a separate, explicit
        // action rather than a repair attempted from the paths that need a key:
        // no secret upload should ever quietly write silicon as a side effect.
        app.registerHandler(OPTIONS_PATH + "/provision-device-key", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::provision-device-key";

            AuditLog::logHandlerAccess(req, "/options/provision-device-key");

            // SECURITY: Restrict to POST method only
            if (req->getMethod() != HttpMethod::Post) {
                LOG_WARN << "SECURITY: Rejected non-POST request to /options/provision-device-key from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req, "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                callback(resp);
                return;
            }

            // Require the caller to have named the irreversible thing it is
            // asking for. A bare POST -- a stray retry, a replayed request --
            // must not be enough to write OTP.
            auto jsonBody = req->getJsonObject();
            const std::string confirm = (jsonBody && jsonBody->isMember("confirm"))
                                        ? (*jsonBody)["confirm"].asString() : "";
            if (confirm != "BURN OTP") {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Generating a device key writes to OTP and cannot be undone. "
                    "Confirm the operation to proceed.",
                    drogon::k400BadRequest, "Confirmation Required", "CONFIRMATION_REQUIRED");
                callback(resp);
                return;
            }

            const auto before = keywrap::deviceKeyStatus();
            if (before.state == keywrap::DeviceKeyState::Ok) {
                // Already done, by us or by anything else that programmed the
                // slot. Idempotent success rather than an error.
                Json::Value jsonResponse;
                jsonResponse["provisioned"] = false;
                jsonResponse["available"] = true;
                jsonResponse["state"] = keywrap::stateName(before.state);
                jsonResponse["message"] = "This host already has a device key.";
                auto resp = HttpResponse::newHttpResponse();
                resp->setStatusCode(k200OK);
                resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
                resp->setBody(Json::FastWriter().write(jsonResponse));
                callback(resp);
                return;
            }

            if (before.state != keywrap::DeviceKeyState::Blank) {
                LOG_ERROR << "Refusing to provision device key: " << before.reason;
                callback(provisioner::utils::createDeviceKeyErrorResponse(
                    req, "generate a device key", before));
                return;
            }

            LOG_WARN << "Provisioning device key in OTP slot " << before.keyId
                     << " on explicit operator consent; this is irreversible";
            AuditLog::logFileSystemAccess("PROVISION_DEVICE_KEY",
                                          "otp:key-" + std::to_string(before.keyId),
                                          true, auth::username(req), "operator-confirmed OTP write");

            keywrap::DeviceKeyStatus after;
            const bool ok = keywrap::provisionDeviceKey(after);
            if (!ok) {
                LOG_ERROR << "Device key provisioning failed: " << after.reason;
                AuditLog::logFileSystemAccess("PROVISION_DEVICE_KEY",
                                              "otp:key-" + std::to_string(before.keyId),
                                              false, auth::username(req), after.reason);
                callback(provisioner::utils::createDeviceKeyErrorResponse(
                    req, "generate a device key", after));
                return;
            }

            LOG_INFO << "Device key provisioned; secrets can now be encrypted at rest";

            Json::Value jsonResponse;
            jsonResponse["provisioned"] = true;
            jsonResponse["available"] = true;
            jsonResponse["state"] = keywrap::stateName(after.state);
            jsonResponse["key_id"] = after.keyId;
            jsonResponse["message"] = "Device key generated. Secrets are now encrypted at rest.";
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Stages a bootloader update for this station, when its firmware is
        // too old for rpi-fw-crypto. The UI cannot write the boot partition,
        // so a oneshot unit runs rpi-eeprom-update -a; it never reboots.
        app.registerHandler(OPTIONS_PATH + "/update-station-bootloader", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            AuditLog::logHandlerAccess(req, "/options/update-station-bootloader");
            if (req->getMethod() != HttpMethod::Post) {
                callback(provisioner::utils::createErrorResponse(
                    req, "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed, "Method Not Allowed", "METHOD_NOT_ALLOWED"));
                return;
            }
            if (!keywrap::deviceKeyStatus().bootloaderUpdateMayHelp) {
                callback(provisioner::utils::createErrorResponse(
                    req, "This station's bootloader is not the cause of its device key problem.",
                    drogon::k409Conflict, "Not Applicable", "NOT_APPLICABLE"));
                return;
            }
            std::error_code ec;
            std::filesystem::remove(STATION_UPDATE_STATUS, ec);

            sd_bus *bus = nullptr;
            sd_bus_error error = SD_BUS_ERROR_NULL;
            sd_bus_message *reply = nullptr;
            int r = sd_bus_open_system(&bus);
            if (r >= 0) {
                r = sd_bus_call_method(bus, "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                                       "org.freedesktop.systemd1.Manager", "StartUnit", &error, &reply,
                                       "ss", "rpi-sb-station-bootloader-update.service", "replace");
            }
            const std::string why = error.message ? error.message : (r < 0 ? strerror(-r) : "");
            sd_bus_message_unref(reply);
            sd_bus_error_free(&error);
            sd_bus_unref(bus);

            AuditLog::logFileSystemAccess("UPDATE_STATION_BOOTLOADER", "rpi-sb-station-bootloader-update.service",
                                          r >= 0, auth::username(req), why);
            if (r < 0) {
                LOG_ERROR << "Could not start the station bootloader update: " << why;
                callback(provisioner::utils::createErrorResponse(
                    req, "Could not start the bootloader update: " + why,
                    drogon::k500InternalServerError, "Update Not Started", "UPDATE_NOT_STARTED"));
                return;
            }
            Json::Value jsonResponse;
            jsonResponse["state"] = "running";
            auto resp = HttpResponse::newHttpJsonResponse(jsonResponse);
            resp->setStatusCode(k202Accepted);
            callback(resp);
        });

        // The last station bootloader update's result, from its status file.
        app.registerHandler(OPTIONS_PATH + "/station-bootloader-update", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            Json::Value jsonResponse;
            jsonResponse["state"] = "none";
            std::ifstream in(STATION_UPDATE_STATUS);
            std::string line, output;
            bool inOutput = false;
            while (in && std::getline(in, line)) {
                if (inOutput) { output += line + "\n"; continue; }
                if (line == "---") { inOutput = true; continue; }
                const auto eq = line.find('=');
                if (eq != std::string::npos && line.substr(0, eq) == "state") jsonResponse["state"] = line.substr(eq + 1);
            }
            jsonResponse["output"] = output;
            callback(HttpResponse::newHttpJsonResponse(jsonResponse));
        });

        // Encryption-at-rest status endpoint (GET) - reports, per secret,
        // whether it is configured and whether it is device-wrapped at rest.
        // Drives the site-wide migration banner and the per-secret controls.
        // Never returns any secret value.
        app.registerHandler(OPTIONS_PATH + "/encryption-status", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::encryption-status";

            AuditLog::logHandlerAccess(req, "/options/encryption-status");

            Json::Value jsonResponse;

            bool pinConfigured = utils::isPkcs11PinConfigured();
            bool pinWrapped = pinConfigured ? utils::isFileDeviceWrapped(utils::PKCS11_PIN_FILE) : true;
            jsonResponse["pin"]["configured"] = pinConfigured;
            jsonResponse["pin"]["wrapped"] = pinWrapped;

            auto keyPathOpt = utils::getConfigValue("CUSTOMER_KEY_FILE_PEM");
            std::string keyPath = keyPathOpt ? *keyPathOpt : "";
            bool keyConfigured = !keyPath.empty() && std::filesystem::exists(keyPath);
            bool keyWrapped = keyConfigured ? utils::isFileDeviceWrapped(keyPath) : true;
            jsonResponse["key"]["configured"] = keyConfigured;
            jsonResponse["key"]["wrapped"] = keyWrapped;

            jsonResponse["anyUnwrapped"] = utils::hasUnwrappedSecretsAtRest();

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // Secret migration endpoint (POST) - wraps a previously-plaintext secret
        // in place at rest, ONLY on explicit user consent from the UI. Body:
        // { "target": "pin" | "key" | "all" }. Idempotent: already-wrapped
        // secrets are a no-op success.
        app.registerHandler(OPTIONS_PATH + "/migrate-secrets", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::migrate-secrets";

            AuditLog::logHandlerAccess(req, "/options/migrate-secrets");

            // SECURITY: Restrict to POST method only
            if (req->getMethod() != HttpMethod::Post) {
                LOG_WARN << "SECURITY: Rejected non-POST request to /options/migrate-secrets from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req, "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed, "Method Not Allowed", "METHOD_NOT_ALLOWED");
                callback(resp);
                return;
            }

            auto jsonBody = req->getJsonObject();
            std::string target = (jsonBody && jsonBody->isMember("target"))
                                 ? (*jsonBody)["target"].asString() : "all";
            bool doPin = (target == "pin" || target == "all");
            bool doKey = (target == "key" || target == "all");

            // Every wrap below shares one precondition, so check it once and
            // name it. Reporting "one or more secrets could not be wrapped"
            // when the answer is "this host has no key yet" tells the operator
            // to suspect the secrets rather than the station.
            const auto deviceKey = keywrap::deviceKeyStatus();
            if (deviceKey.state != keywrap::DeviceKeyState::Ok) {
                LOG_ERROR << "Rejecting secret migration: " << deviceKey.reason;
                callback(provisioner::utils::createDeviceKeyErrorResponse(
                    req, "encrypt stored secrets at rest", deviceKey));
                return;
            }

            Json::Value jsonResponse;
            bool ok = true;

            if (doPin && utils::isPkcs11PinConfigured()) {
                bool r = utils::wrapFileInPlace(utils::PKCS11_PIN_FILE, auth::username(req));
                jsonResponse["pin"]["migrated"] = r;
                ok = ok && r;
            }
            if (doKey) {
                auto keyPathOpt = utils::getConfigValue("CUSTOMER_KEY_FILE_PEM");
                std::string keyPath = keyPathOpt ? *keyPathOpt : "";
                if (!keyPath.empty() && std::filesystem::exists(keyPath)) {
                    bool r = utils::wrapFileInPlace(keyPath, auth::username(req));
                    jsonResponse["key"]["migrated"] = r;
                    ok = ok && r;
                }
            }

            jsonResponse["success"] = ok;
            if (!ok) {
                jsonResponse["error"] = "One or more secrets could not be wrapped. "
                                        "Check that this is the device the secret belongs to.";
            }

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(ok ? k200OK : drogon::k500InternalServerError);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // PKCS#11 provider readiness endpoint (GET) - reports whether the
        // pkcs11-provider is installed/loadable. Touches no token, needs no PIN.
        app.registerHandler(OPTIONS_PATH + "/pkcs11-status", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::pkcs11-status";

            AuditLog::logHandlerAccess(req, "/options/pkcs11-status");

            Json::Value jsonResponse;
            jsonResponse["providerAvailable"] = utils::isPkcs11ProviderAvailable();

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // PKCS#11 discovery endpoint (POST) - enumerates the key objects visible
        // across tokens so the UI can offer a picker instead of a hand-typed URI.
        app.registerHandler(OPTIONS_PATH + "/pkcs11-discover", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::pkcs11-discover";

            AuditLog::logHandlerAccess(req, "/options/pkcs11-discover");

            // SECURITY: Restrict to POST method only (may carry a PIN)
            if (req->getMethod() != HttpMethod::Post) {
                LOG_WARN << "SECURITY: Rejected non-POST request to /options/pkcs11-discover from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed,
                    "Method Not Allowed",
                    "METHOD_NOT_ALLOWED"
                );
                callback(resp);
                return;
            }

            // Optional PIN (some tokens require login to list private objects).
            // Body is optional; absence just means "use the stored PIN if any".
            std::string pin;
            auto jsonBody = req->getJsonObject();
            if (jsonBody && jsonBody->isMember("pin")) {
                pin = (*jsonBody)["pin"].asString();
            }

            auto discovery = utils::discoverPkcs11(pin);

            Json::Value jsonResponse;
            jsonResponse["providerAvailable"] = discovery.providerAvailable;
            if (!discovery.errorMessage.empty()) {
                jsonResponse["errorMessage"] = discovery.errorMessage;
            }
            Json::Value objects(Json::arrayValue);
            for (const auto& obj : discovery.objects) {
                Json::Value o;
                o["uri"] = obj.uri;
                o["label"] = obj.label;
                o["token"] = obj.token;
                o["type"] = obj.type;
                objects.append(o);
            }
            jsonResponse["objects"] = objects;

            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k200OK);
            resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            resp->setBody(Json::FastWriter().write(jsonResponse));
            callback(resp);
        });

        // PKCS#11 PIN save endpoint (POST) - saves PIN securely
        app.registerHandler(OPTIONS_PATH + "/set-pkcs11-pin", [](const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback) {
            LOG_INFO << "Options::set-pkcs11-pin";
            
            AuditLog::logHandlerAccess(req, "/options/set-pkcs11-pin");

            // SECURITY: Restrict to POST method only
            if (req->getMethod() != HttpMethod::Post) {
                LOG_WARN << "SECURITY: Rejected non-POST request to /options/set-pkcs11-pin from " << AuditLog::getClientIP(req);
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "This endpoint only accepts POST requests",
                    drogon::k405MethodNotAllowed,
                    "Method Not Allowed",
                    "METHOD_NOT_ALLOWED"
                );
                callback(resp);
                return;
            }

            // Parse JSON body
            auto jsonBody = req->getJsonObject();
            if (!jsonBody) {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Invalid JSON body",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "INVALID_JSON"
                );
                callback(resp);
                return;
            }

            // Get PIN from request
            if (!jsonBody->isMember("pin")) {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "PIN is required",
                    drogon::k400BadRequest,
                    "Invalid Request",
                    "MISSING_PIN"
                );
                callback(resp);
                return;
            }

            std::string pin = (*jsonBody)["pin"].asString();
            
            // Handle empty PIN as a request to remove the PIN
            if (pin.empty()) {
                if (utils::removePkcs11Pin(auth::username(req))) {
                    Json::Value jsonResponse;
                    jsonResponse["success"] = true;
                    jsonResponse["configured"] = false;
                    jsonResponse["message"] = "PIN removed";
                    
                    auto resp = HttpResponse::newHttpResponse();
                    resp->setStatusCode(k200OK);
                    resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
                    resp->setBody(Json::FastWriter().write(jsonResponse));
                    callback(resp);
                } else {
                    auto resp = provisioner::utils::createErrorResponse(
                        req,
                        "Failed to remove PIN",
                        drogon::k500InternalServerError,
                        "Storage Error",
                        "PIN_REMOVE_ERROR"
                    );
                    callback(resp);
                }
                return;
            }
            
            // SECURITY: Basic PIN validation (not empty, reasonable length)
            if (pin.length() > 256) {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "PIN is too long (max 256 characters)",
                    drogon::k400BadRequest,
                    "Invalid PIN",
                    "PIN_TOO_LONG"
                );
                callback(resp);
                return;
            }

            // Ask whether this host can wrap at all before storing, so a
            // station whose OTP key slot was never programmed is told that --
            // and told it can be fixed -- instead of receiving a bare 500 with
            // the reason only in the journal. savePkcs11Pin() makes the same
            // check and refuses on its own; this one exists to carry the reason
            // and the remedy back to the caller, which a bool cannot.
            {
                const auto deviceKey = keywrap::deviceKeyStatus();
                if (deviceKey.state != keywrap::DeviceKeyState::Ok) {
                    LOG_ERROR << "Rejecting PIN save: " << deviceKey.reason;
                    AuditLog::logFileSystemAccess("WRITE_PIN", utils::PKCS11_PIN_FILE,
                                                  false, auth::username(req), "no usable device key");
                    callback(provisioner::utils::createDeviceKeyErrorResponse(
                        req, "store the HSM PIN", deviceKey));
                    return;
                }
            }

            // Save the PIN securely
            if (utils::savePkcs11Pin(pin, auth::username(req))) {
                Json::Value jsonResponse;
                jsonResponse["success"] = true;
                jsonResponse["configured"] = true;
                // SECURITY: Never return the actual PIN value
                
                auto resp = HttpResponse::newHttpResponse();
                resp->setStatusCode(k200OK);
                resp->setContentTypeCode(drogon::CT_APPLICATION_JSON);
                resp->setBody(Json::FastWriter().write(jsonResponse));
                callback(resp);
            } else {
                auto resp = provisioner::utils::createErrorResponse(
                    req,
                    "Failed to save PIN securely",
                    drogon::k500InternalServerError,
                    "Storage Error",
                    "PIN_SAVE_ERROR"
                );
                callback(resp);
            }
        });
    }
}