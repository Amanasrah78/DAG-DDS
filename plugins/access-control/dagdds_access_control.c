#include "capability_policy.h"

#include <dds/security/dds_security_api.h>
#include <dds/security/dds_security_api_access_control.h>

#include <dlfcn.h>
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
    char state_path[512];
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
            policy, (uint32_t)domain_id, partition_name, direction,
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
           policy_allows(plugin, domain_id, topic_name, partition, "publish");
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
           policy_allows(plugin, domain_id, topic_name, partition, "subscribe");
}

int init_dagdds_access_control(
    const char *argument, void **context, struct ddsi_domaingv *gv)
{
    dagdds_access_control_t *plugin;
    plugin_init_t delegate_init;
    void *delegate_context = NULL;
    const char *environment_path = getenv("DAGDDS_CAPABILITY_STATE");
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
    plugin->delegate->check_create_datawriter = check_create_datawriter;
    plugin->delegate->check_create_datareader = check_create_datareader;
    if (snprintf(plugin->state_path, sizeof(plugin->state_path), "%s",
                 state_path) < 0 || strlen(state_path) >= sizeof(plugin->state_path))
        goto error_delegate;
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
        plugin->delegate_fini(plugin->delegate);
        dlclose(plugin->library);
        free(plugin);
    }
    return 0;
}
