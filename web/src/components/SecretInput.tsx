import type { ComponentProps } from 'react';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';

/**
 * A masked input that is not type="password", so password managers don't offer
 * to save the key and password as a login (they would then hold a secret's
 * full decryption material).
 */
export function SecretInput(props: Omit<ComponentProps<typeof Input>, 'type'>) {
    return (
        <Input
            {...props}
            type="text"
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            data-1p-ignore=""
            data-lpignore="true"
            data-bwignore=""
            data-form-type="other"
            className={cn('[-webkit-text-security:disc]', props.className)}
        />
    );
}
