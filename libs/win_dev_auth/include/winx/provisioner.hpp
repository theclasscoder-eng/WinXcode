#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "winx/developer_api.hpp"
#include "winx/identity.hpp"
#include "winx/plist.hpp"
#include "winx/provisioning_profile.hpp"

namespace winx::auth {

struct ProvisionRequest {
    std::string bundle_id;
    // What the profile is for. Development profiles list one device (below);
    // ad-hoc ones list every enabled iOS device in the account; App Store
    // ones list none. The last two use an Apple Distribution certificate.
    ProfileKind kind = ProfileKind::Development;
    // Only used for development profiles.
    std::string device_udid;
    // Shown in the developer portal if the device has to be registered.
    std::string device_name = "iPhone";
    // Key under which the signing identity is stored: team ID or issuer ID.
    std::string account;
};

struct ProvisionResult {
    SigningIdentity identity;
    ProvisioningProfile profile;
    plist::Value entitlements;
};

// Makes sure everything needed to sign `bundle_id` exists on Apple's side and
// locally, creating whatever is missing: device registration (development),
// bundle ID, certificate and provisioning profile. It never revokes a
// certificate.
class Provisioner {
public:
    using Log = std::function<void(const std::string&)>;

    Provisioner(DeveloperApi& api, IdentityStore& identities, Log log = {});

    ProvisionResult provision(const ProvisionRequest& request);

    static std::string profile_name_for(std::string_view bundle_id,
                                        ProfileKind kind = ProfileKind::Development);
    // The App Store Connect API names for what a kind of profile needs.
    static std::string_view certificate_type_for(ProfileKind kind);
    static std::string_view profile_type_for(ProfileKind kind);

private:
    Device ensure_device(const ProvisionRequest& request);
    BundleId ensure_bundle_id(const ProvisionRequest& request);
    IdentityStore::Stored ensure_identity(const ProvisionRequest& request);
    // Every enabled iOS device, for ad-hoc profiles.
    std::vector<Device> distribution_devices();
    void say(const std::string& message) const;

    DeveloperApi& api_;
    IdentityStore& identities_;
    Log log_;
};

}  // namespace winx::auth
