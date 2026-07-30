#include <dds/ddsi/ddsi_typelib.h>

#include <stdio.h>
#include <stdlib.h>

#include "dagdds_types.h"

typedef struct {
    const char *type_name;
    const dds_topic_descriptor_t *descriptor;
} type_entry_t;

static int print_identifiers(const type_entry_t *entry)
{
    const struct dds_type_meta_ser *serialized =
        &entry->descriptor->type_information;
    ddsi_typeinfo_t *type_info;
    const ddsi_typeid_t *minimal;
    const ddsi_typeid_t *complete;
    struct ddsi_typeid_str minimal_text;
    struct ddsi_typeid_str complete_text;

    if (serialized->data == NULL || serialized->sz == 0U) {
        fprintf(stderr,
                "XTYPES_ID_ERROR: %s has no type information\n",
                entry->type_name);
        return EXIT_FAILURE;
    }

    type_info = ddsi_typeinfo_deser(
        serialized->data,
        serialized->sz);

    if (type_info == NULL) {
        fprintf(stderr,
                "XTYPES_ID_ERROR: cannot deserialize %s\n",
                entry->type_name);
        ddsi_typeinfo_free(type_info);
        return EXIT_FAILURE;
    }

    minimal = ddsi_typeinfo_minimal_typeid(type_info);
    complete = ddsi_typeinfo_complete_typeid(type_info);

    if (minimal == NULL || complete == NULL) {
        fprintf(stderr,
                "XTYPES_ID_ERROR: identifiers missing for %s\n",
                entry->type_name);
        ddsi_typeinfo_free(type_info);
        return EXIT_FAILURE;
    }

    printf("%s\t%s\t%s\n",
           entry->type_name,
           ddsi_make_typeid_str(&minimal_text, minimal),
           ddsi_make_typeid_str(&complete_text, complete));

    ddsi_typeinfo_free(type_info);
    return EXIT_SUCCESS;
}

int main(void)
{
    const type_entry_t entries[] = {
        {"dagdds::VibrationTelemetry",
         &dagdds_VibrationTelemetry_desc},
        {"dagdds::DiagnosticRequest",
         &dagdds_DiagnosticRequest_desc},
        {"dagdds::DiagnosticResult",
         &dagdds_DiagnosticResult_desc},
        {"dagdds::ControlCommand",
         &dagdds_ControlCommand_desc},
        {"dagdds::ControlAcknowledgement",
         &dagdds_ControlAcknowledgement_desc},
        {"dagdds::AuthorizationRequest",
         &dagdds_AuthorizationRequest_desc},
        {"dagdds::AuthorizationDecision",
         &dagdds_AuthorizationDecision_desc},
        {"dagdds::RevocationNotice",
         &dagdds_RevocationNotice_desc},
        {"dagdds::AuditEvent",
         &dagdds_AuditEvent_desc}
    };
    const size_t entry_count =
        sizeof(entries) / sizeof(entries[0]);
    size_t index;

    puts("type_name\tminimal_type_id\tcomplete_type_id");

    for (index = 0U; index < entry_count; ++index) {
        if (print_identifiers(&entries[index]) != EXIT_SUCCESS) {
            return EXIT_FAILURE;
        }
    }

    return EXIT_SUCCESS;
}
