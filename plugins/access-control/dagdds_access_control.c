#include "capability_policy.h"

#include <dds/security/dds_security_api.h>
#include <dds/security/dds_security_api_access_control.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef int (*plugin_init_t)(const char *, void **, struct ddsi_domaingv *);
typedef int (*plugin_fini_t)(void *);

typedef struct {
    void *library;
    dds_security_access_control *delegate;
    plugin_fini_t delegate_fini;
    DDS_Security_access_control_check_create_datawriter original_writer;
    DDS_Security_access_control_check_create_datareader original_reader;
    DDS_Security_access_control_validate_remote_permissions
        original_validate_remote;
    DDS_Security_access_control_check_remote_datawriter
        original_remote_writer;
    DDS_Security_access_control_check_remote_datareader
        original_remote_reader;
    DDS_Security_access_control_return_permissions_handle
        original_return_handle;
    char state_path[512];
    char local_fingerprint[65];
    struct {
        DDS_Security_PermissionsHandle handle;
        char fingerprint[65];
        bool used;
    } identities[128];
    pthread_mutex_t lock;
} dagdds_access_control_t;

static dagdds_access_control_t *active_plugin;

static const char *single_partition(
    const DDS_Security_PartitionQosPolicy *partition)
{
    if (partition == NULL || partition->name._length != 1U ||
        partition->name._buffer == NULL) return NULL;
    return partition->name._buffer[0];
}

static bool requires_capability(const char *topic)
{
    return topic != NULL &&
           (strcmp(topic, "DAGDDS_ControlCommand") == 0 ||
            strcmp(topic, "DAGDDS_ControlAcknowledgement") == 0);
}

static bool policy_allows(dagdds_access_control_t *plugin,
                          const char *participant_fingerprint,
                          DDS_Security_DomainId domain_id,
                          const char *topic,
                          const DDS_Security_PartitionQosPolicy *partition,
                          const char *direction)
{
    dagdds_capability_policy_t *policy;
    const char *partition_name;
    bool allowed;
    if (!requires_capability(topic)) return true;
    partition_name = single_partition(partition);
    if (partition_name == NULL) return false;
    policy = calloc(1U, sizeof(*policy));
    if (policy == NULL) return false;
    allowed = dagdds_capability_policy_load(plugin->state_path, policy) &&
        dagdds_capability_policy_allows(
            policy, participant_fingerprint, (uint32_t)domain_id,
            partition_name, direction,
            topic, (int64_t)time(NULL));
    free(policy);
    return allowed;
}

static DDS_Security_boolean check_create_datawriter(
    dds_security_access_control *instance,
    DDS_Security_PermissionsHandle permissions_handle,
    DDS_Security_DomainId domain_id, const DDS_Security_char *topic_name,
    const DDS_Security_Qos *writer_qos,
    const DDS_Security_PartitionQosPolicy *partition,
    const DDS_Security_DataTags *data_tag,
    DDS_Security_SecurityException *exception)
{
    dagdds_access_control_t *plugin = active_plugin;
    if (plugin == NULL || instance != plugin->delegate) return false;
    return plugin->original_writer(
               instance, permissions_handle, domain_id, topic_name,
               writer_qos, partition, data_tag, exception) &&
           policy_allows(plugin, plugin->local_fingerprint, domain_id,
                         topic_name, partition, "publish");
}

static DDS_Security_boolean check_create_datareader(
    dds_security_access_control *instance,
    DDS_Security_PermissionsHandle permissions_handle,
    DDS_Security_DomainId domain_id, const DDS_Security_char *topic_name,
    const DDS_Security_Qos *reader_qos,
    const DDS_Security_PartitionQosPolicy *partition,
    const DDS_Security_DataTags *data_tag,
    DDS_Security_SecurityException *exception)
{
    dagdds_access_control_t *plugin = active_plugin;
    if (plugin == NULL || instance != plugin->delegate) return false;
    return plugin->original_reader(
               instance, permissions_handle, domain_id, topic_name,
               reader_qos, partition, data_tag, exception) &&
           policy_allows(plugin, plugin->local_fingerprint, domain_id,
                         topic_name, partition, "subscribe");
}

static bool certificate_fingerprint(
    const DDS_Security_AuthenticatedPeerCredentialToken *token,
    char output[65])
{
    const char *certificate_text = NULL;
    BIO *input = NULL;
    X509 *certificate = NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0U;
    static const char hexadecimal[] = "0123456789abcdef";
    size_t property, index;
    if (token == NULL || token->properties._buffer == NULL) return false;
    for (property = 0U; property < token->properties._length; ++property) {
        const DDS_Security_Property_t *value =
            &token->properties._buffer[property];
        if (value->name != NULL && strcmp(value->name, "c.id") == 0) {
            certificate_text = value->value;
            break;
        }
    }
    if (certificate_text == NULL) return false;
    input = BIO_new_mem_buf(certificate_text, -1);
    if (input != NULL)
        certificate = PEM_read_bio_X509(input, NULL, NULL, NULL);
    if (certificate == NULL ||
        X509_digest(certificate, EVP_sha256(), digest, &digest_length) != 1 ||
        digest_length != 32U) {
        X509_free(certificate);
        BIO_free(input);
        return false;
    }
    for (index = 0U; index < 32U; ++index) {
        output[index * 2U] = hexadecimal[digest[index] >> 4U];
        output[index * 2U + 1U] = hexadecimal[digest[index] & 15U];
    }
    output[64] = '\0';
    X509_free(certificate);
    BIO_free(input);
    return true;
}

static void remember_identity(dagdds_access_control_t *plugin,
                              DDS_Security_PermissionsHandle handle,
                              const char *fingerprint)
{
    size_t index, free_index = 128U;
    pthread_mutex_lock(&plugin->lock);
    for (index = 0U; index < 128U; ++index) {
        if (plugin->identities[index].used &&
            plugin->identities[index].handle == handle) {
            free_index = index;
            break;
        }
        if (!plugin->identities[index].used && free_index == 128U)
            free_index = index;
    }
    if (free_index < 128U) {
        plugin->identities[free_index].used = true;
        plugin->identities[free_index].handle = handle;
        (void)snprintf(plugin->identities[free_index].fingerprint, 65U,
                       "%s", fingerprint);
    }
    pthread_mutex_unlock(&plugin->lock);
}

static bool lookup_identity(dagdds_access_control_t *plugin,
                            DDS_Security_PermissionsHandle handle,
                            char fingerprint[65])
{
    size_t index;
    bool found = false;
    pthread_mutex_lock(&plugin->lock);
    for (index = 0U; index < 128U; ++index) {
        if (plugin->identities[index].used &&
            plugin->identities[index].handle == handle) {
            memcpy(fingerprint, plugin->identities[index].fingerprint, 65U);
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&plugin->lock);
    return found;
}

static DDS_Security_PermissionsHandle validate_remote_permissions(
    dds_security_access_control *instance,
    const dds_security_authentication *auth_plugin,
    DDS_Security_IdentityHandle local_identity_handle,
    DDS_Security_IdentityHandle remote_identity_handle,
    const DDS_Security_PermissionsToken *remote_permissions_token,
    const DDS_Security_AuthenticatedPeerCredentialToken *remote_credential_token,
    DDS_Security_SecurityException *exception)
{
    dagdds_access_control_t *plugin = active_plugin;
    DDS_Security_PermissionsHandle handle;
    char fingerprint[65];
    if (plugin == NULL || instance != plugin->delegate)
        return DDS_SECURITY_HANDLE_NIL;
    handle = plugin->original_validate_remote(
        instance, auth_plugin, local_identity_handle, remote_identity_handle,
        remote_permissions_token, remote_credential_token, exception);
    if (handle != DDS_SECURITY_HANDLE_NIL &&
        certificate_fingerprint(remote_credential_token, fingerprint)) {
        remember_identity(plugin, handle, fingerprint);
        fprintf(stderr,
                "DAGDDS_AC_REMOTE_IDENTITY: fingerprint=%s\n",
                fingerprint);
    } else if (handle != DDS_SECURITY_HANDLE_NIL) {
        fprintf(stderr,
                "DAGDDS_AC_DENY: authenticated peer certificate "
                "fingerprint unavailable\n");
        (void)plugin->original_return_handle(instance, handle, exception);
        return DDS_SECURITY_HANDLE_NIL;
    }
    return handle;
}

static DDS_Security_boolean check_remote_datawriter(
    dds_security_access_control *instance,
    DDS_Security_PermissionsHandle permissions_handle,
    DDS_Security_DomainId domain_id,
    const DDS_Security_PublicationBuiltinTopicDataSecure *publication,
    DDS_Security_SecurityException *exception)
{
    dagdds_access_control_t *plugin = active_plugin;
    char fingerprint[65];
    if (plugin == NULL || instance != plugin->delegate || publication == NULL)
        return false;
    if (!plugin->original_remote_writer(
            instance, permissions_handle, domain_id, publication, exception)) {
        if (requires_capability(publication->topic_name))
            fprintf(stderr,
                    "DAGDDS_AC_DENY: baseline remote writer policy "
                    "topic=%s\n", publication->topic_name);
        return false;
    }
    if (!requires_capability(publication->topic_name)) return true;
    if (!lookup_identity(plugin, permissions_handle, fingerprint)) {
        fprintf(stderr,
                "DAGDDS_AC_DENY: remote writer identity not mapped "
                "topic=%s\n", publication->topic_name);
        return false;
    }
    if (!policy_allows(plugin, fingerprint, domain_id,
                       publication->topic_name, &publication->partition,
                       "publish")) {
        fprintf(stderr,
                "DAGDDS_AC_DENY: remote writer capability mismatch "
                "fingerprint=%s topic=%s\n",
                fingerprint, publication->topic_name);
        return false;
    }
    return true;
}

static DDS_Security_boolean check_remote_datareader(
    dds_security_access_control *instance,
    DDS_Security_PermissionsHandle permissions_handle,
    DDS_Security_DomainId domain_id,
    const DDS_Security_SubscriptionBuiltinTopicDataSecure *subscription,
    DDS_Security_boolean *relay_only,
    DDS_Security_SecurityException *exception)
{
    dagdds_access_control_t *plugin = active_plugin;
    char fingerprint[65];
    if (plugin == NULL || instance != plugin->delegate || subscription == NULL)
        return false;
    if (!plugin->original_remote_reader(
            instance, permissions_handle, domain_id, subscription,
            relay_only, exception)) return false;
    if (!requires_capability(subscription->topic_name)) return true;
    return lookup_identity(plugin, permissions_handle, fingerprint) &&
           policy_allows(plugin, fingerprint, domain_id,
                         subscription->topic_name, &subscription->partition,
                         "subscribe");
}

static DDS_Security_boolean return_permissions_handle(
    dds_security_access_control *instance,
    DDS_Security_PermissionsHandle permissions_handle,
    DDS_Security_SecurityException *exception)
{
    dagdds_access_control_t *plugin = active_plugin;
    size_t index;
    DDS_Security_boolean result;
    if (plugin == NULL || instance != plugin->delegate) return false;
    result = plugin->original_return_handle(
        instance, permissions_handle, exception);
    pthread_mutex_lock(&plugin->lock);
    for (index = 0U; index < 128U; ++index)
        if (plugin->identities[index].used &&
            plugin->identities[index].handle == permissions_handle)
            memset(&plugin->identities[index], 0,
                   sizeof(plugin->identities[index]));
    pthread_mutex_unlock(&plugin->lock);
    return result;
}

int init_dagdds_access_control(
    const char *argument, void **context, struct ddsi_domaingv *gv)
{
    dagdds_access_control_t *plugin;
    plugin_init_t delegate_init;
    void *delegate_context = NULL;
    const char *environment_path = getenv("DAGDDS_CAPABILITY_STATE");
    const char *local_fingerprint =
        getenv("DAGDDS_LOCAL_PARTICIPANT_FINGERPRINT");
    const char *state_path =
        environment_path != NULL && environment_path[0] != '\0'
          ? environment_path
          : (argument != NULL && argument[0] != '\0'
               ? argument
               : "/var/lib/dagdds/capabilities/active.state");
    if (context == NULL) return -1;
    plugin = calloc(1U, sizeof(*plugin));
    if (plugin == NULL) return -1;
    plugin->library = dlopen("libdds_security_ac.so", RTLD_NOW | RTLD_LOCAL);
    if (plugin->library == NULL) goto error;
    {
        void *symbol = dlsym(plugin->library, "init_access_control");
        memcpy(&delegate_init, &symbol, sizeof(delegate_init));
        symbol = dlsym(plugin->library, "finalize_access_control");
        memcpy(&plugin->delegate_fini, &symbol,
               sizeof(plugin->delegate_fini));
    }
    if (delegate_init == NULL || plugin->delegate_fini == NULL ||
        delegate_init(NULL, &delegate_context, gv) != 0) goto error;
    plugin->delegate = delegate_context;
    if (active_plugin != NULL) goto error_delegate;
    plugin->original_writer = plugin->delegate->check_create_datawriter;
    plugin->original_reader = plugin->delegate->check_create_datareader;
    plugin->original_validate_remote =
        plugin->delegate->validate_remote_permissions;
    plugin->original_remote_writer =
        plugin->delegate->check_remote_datawriter;
    plugin->original_remote_reader =
        plugin->delegate->check_remote_datareader;
    plugin->original_return_handle =
        plugin->delegate->return_permissions_handle;
    plugin->delegate->check_create_datawriter = check_create_datawriter;
    plugin->delegate->check_create_datareader = check_create_datareader;
    plugin->delegate->validate_remote_permissions = validate_remote_permissions;
    plugin->delegate->check_remote_datawriter = check_remote_datawriter;
    plugin->delegate->check_remote_datareader = check_remote_datareader;
    plugin->delegate->return_permissions_handle = return_permissions_handle;
    if (snprintf(plugin->state_path, sizeof(plugin->state_path), "%s",
                 state_path) < 0 || strlen(state_path) >= sizeof(plugin->state_path))
        goto error_delegate;
    if (local_fingerprint == NULL || strlen(local_fingerprint) != 64U)
        plugin->local_fingerprint[0] = '\0';
    else
        memcpy(plugin->local_fingerprint, local_fingerprint, 65U);
    if (pthread_mutex_init(&plugin->lock, NULL) != 0) goto error_delegate;
    active_plugin = plugin;
    *context = plugin->delegate;
    return 0;
error_delegate:
    plugin->delegate_fini(plugin->delegate);
error:
    if (plugin->library != NULL) dlclose(plugin->library);
    free(plugin);
    return -1;
}

int finalize_dagdds_access_control(void *context)
{
    dagdds_access_control_t *plugin = active_plugin;
    if (plugin != NULL && context == plugin->delegate) {
        active_plugin = NULL;
        pthread_mutex_destroy(&plugin->lock);
        plugin->delegate_fini(plugin->delegate);
        dlclose(plugin->library);
        free(plugin);
    }
    return 0;
}
