/* A queued link points at the payload, eight bytes past its header.
 * A task can have several entries interleaved with other recipients. */
#include "scheduler.h"

typedef struct {
    void *next;
    uint16_t length;
    Byte owner, reserved;
} Header;
_Static_assert(sizeof(Header)==8 && offsetof(Header,owner)==6,"message header");
extern void *pending_messages;

static Header *header(void *payload)
{
    return (Header *)payload-1;
}

static __attribute__((noinline)) void reset_inbox(void)
{
    pending_messages=NULL;
}

/* Keep the original public address. GCC can place the larger body
 * in another free part of the same execution region. */
void ble_reset_pending(void)
{
    reset_inbox();
}

void queue_append(void **head,void *payload)
{
    header(payload)->next=NULL;
    while (*head) head=&header(*head)->next;
    *head=payload;
}

unsigned release_task_message(void *payload)
{
    if (!payload) return BAD_MESSAGE;
    if (header(payload)->owner!=DETACHED) return BUSY;
    pool_release(payload);
    return 0;
}

void *message_alloc(unsigned size)
{
    if (!size) return NULL;
    Header *m=pool_reserve((uint16_t)(sizeof(Header)+size),(uint16_t)(0x4d00|size));
    if (!m) return NULL;
    m->next=NULL;
    m->length=size;
    m->owner=DETACHED;
    return m+1;
}

unsigned message_send(unsigned task,void *payload)
{
    if (!payload) return BAD_MESSAGE;
    if (task<TASK_GROUPS || task>=ble_runtime.count) {
        release_task_message(payload);
        return BAD_TASK;
    }
    Header *m=header(payload);
    if (m->next || m->owner!=DETACHED) {
        release_task_message(payload);
        return BAD_MESSAGE;
    }
    m->owner=task;
    queue_append(&pending_messages,payload);
    return post_task_bits(task,MESSAGE);
}

void *take_task_message(unsigned task)
{
    void **link=&pending_messages;
    while (*link && header(*link)->owner!=task)
        link=&header(*link)->next;
    void *payload=*link;
    /* Look past the first match before dropping its event flag. */
    void *later=payload ? header(payload)->next : NULL;
    while (later && header(later)->owner!=task)
        later=header(later)->next;
    if (later) post_task_bits(task,MESSAGE);
    else clear_task_bits(task,MESSAGE);
    if (payload) {
        Header *m=header(payload);
        *link=m->next;
        m->next=NULL;
        m->owner=DETACHED;
    }
    return payload;
}

unsigned post_task_bits(unsigned task,unsigned events)
{
    if (task>=ble_runtime.count) return BAD_TASK;
    ble_events[task]|=events;
    return 0;
}

/* This entry masks pending bits only. The historic symbol is preserved
 * for existing callers. clear_task_bits also retires a scheduled timer. */
unsigned cancel_task_timer(unsigned task,unsigned events)
{
    if (task>=ble_runtime.count) return BAD_TASK;
    ble_events[task]&=~events;
    return 0;
}
