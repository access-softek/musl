#include <signal.h>
#include <errno.h>
#include <string.h>
#include "syscall.h"
#include "pthread_impl.h"
#include "libc.h"
#include "lock.h"
#include "ksigaction.h"

static int unmask_done;
static unsigned long handler_set[_NSIG/(8*sizeof(long))];

void __get_handler_set(sigset_t *set)
{
	memcpy(set, handler_set, sizeof handler_set);
}

volatile int __eintr_valid_flag;

#if __has_feature(ptrauth_calls)
/* The kernel calls the handler and the restorer directly, so it must be given
 * unsigned addres. For the handler, type depends on which member of the
 * sa_handler/sa_sigaction union the caller sets, which can be accessed through
 * SA_SIGINFO . */
#if __has_feature(ptrauth_function_pointer_type_discrimination)
#define FPTR_DISC(type) __builtin_ptrauth_type_discriminator(type)
#else
#define FPTR_DISC(type) 0
#endif
#define HANDLER_DISC(flags) (((flags) & SA_SIGINFO) \
	? FPTR_DISC(void (*)(int, siginfo_t *, void *)) \
	: FPTR_DISC(void (*)(int)))
#endif

int __libc_sigaction(int sig, const struct sigaction *restrict sa, struct sigaction *restrict old)
{
	struct k_sigaction ksa, ksa_old;
	if (sa) {
		/* We can't cast the `sa_handler` to `uintptr_t` to perform the
		 * comparison, as that would trigger authentication and fail
		 * under type discrimination, `memcpy` it out first. */
		uintptr_t handler;
		memcpy(&handler, &sa->sa_handler, sizeof handler);
		if (handler > 1UL) {
			a_or_l(handler_set+(sig-1)/(8*sizeof(long)),
				1UL<<(sig-1)%(8*sizeof(long)));

			/* If pthread_create has not yet been called,
			 * implementation-internal signals might not
			 * yet have been unblocked. They must be
			 * unblocked before any signal handler is
			 * installed, so that an application cannot
			 * receive an illegal sigset_t (with them
			 * blocked) as part of the ucontext_t passed
			 * to the signal handler. */
			if (!libc.threaded && !unmask_done) {
				__syscall(SYS_rt_sigprocmask, SIG_UNBLOCK,
					SIGPT_SET, 0, _NSIG/8);
				unmask_done = 1;
			}

			if (!(sa->sa_flags & SA_RESTART)) {
				a_store(&__eintr_valid_flag, 1);
			}
		}
		ksa.handler = sa->sa_handler;
		ksa.flags = sa->sa_flags;
#ifdef SA_RESTORER
		ksa.flags |= SA_RESTORER;
		ksa.restorer = (sa->sa_flags & SA_SIGINFO) ? __restore_rt : __restore;
#if __has_feature(ptrauth_calls)
		/* When the restorer is called by kernel, the restorer pointer is expected to be unsigned.
		 * It was previously implicitly signed, with the discriminator of its type, so perform
		 * authentication. */
		ksa.restorer = __builtin_ptrauth_auth(
			ksa.restorer, /* ptrauth_key_asia */ 0,
			FPTR_DISC(__typeof__(ksa.restorer)));
#endif
#endif
#if __has_feature(ptrauth_calls)
		if (handler > 1UL) {
			/* Authenticate as a `void *`... */
			handler = (uintptr_t)__builtin_ptrauth_auth((void *)handler,
				/* ptrauth_key_asia */ 0, HANDLER_DISC(sa->sa_flags));
			/* ..and store the bits. Again, casting between an
                         * integer and a function pointer type would make the
                         * compiler re-sign the value. */
			memcpy(&ksa.handler, &handler, sizeof handler);
		}
#endif
		memcpy(&ksa.mask, &sa->sa_mask, _NSIG/8);
	}
	int r = __syscall(SYS_rt_sigaction, sig, sa?&ksa:0, old?&ksa_old:0, _NSIG/8);
	if (old && !r) {
		old->sa_handler = ksa_old.handler;
		old->sa_flags = ksa_old.flags;
		memcpy(&old->sa_mask, &ksa_old.mask, _NSIG/8);
	}
	return __syscall_ret(r);
}

int __sigaction(int sig, const struct sigaction *restrict sa, struct sigaction *restrict old)
{
	unsigned long set[_NSIG/(8*sizeof(long))];

	if (sig-32U < 3 || sig-1U >= _NSIG-1) {
		errno = EINVAL;
		return -1;
	}

	/* Doing anything with the disposition of SIGABRT requires a lock,
	 * so that it cannot be changed while abort is terminating the
	 * process and so any change made by abort can't be observed. */
	if (sig == SIGABRT) {
		__block_all_sigs(&set);
		LOCK(__abort_lock);
	}
	int r = __libc_sigaction(sig, sa, old);
	if (sig == SIGABRT) {
		UNLOCK(__abort_lock);
		__restore_sigs(&set);
	}
	return r;
}

weak_alias(__sigaction, sigaction);
