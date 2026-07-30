#include <dds/dds.h>
#include <stdio.h>

int main(void)
{
    dds_entity_t participant = dds_create_participant(0, NULL, NULL);

    if (participant < 0) {
        fprintf(stderr,
                "SECURITY_SMOKE_FAIL: dds_create_participant: %s\n",
                dds_strretcode(participant));
        return 1;
    }

    dds_return_t result = dds_delete(participant);

    if (result < 0) {
        fprintf(stderr,
                "SECURITY_SMOKE_FAIL: dds_delete: %s\n",
                dds_strretcode(result));
        return 1;
    }

    puts("SECURITY_SMOKE_PASS: domain 0 participant created and deleted");
    return 0;
}
