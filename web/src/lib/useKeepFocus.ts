import { type RefObject, useLayoutEffect, useRef } from 'react';

/**
 * Browsers drop the focus of a control that gets disabled. This gives it back
 * once busy ends, or to fallback if the control is gone, unless something else
 * has taken the focus by then.
 */
export function useKeepFocus(busy: boolean, fallback?: RefObject<HTMLElement | null>) {
    const had = useRef<HTMLElement | null>(null);
    useLayoutEffect(() => {
        const active = document.activeElement;
        if (busy) {
            had.current = active instanceof HTMLElement && active !== document.body ? active : null;
            return;
        }
        const control = had.current;
        had.current = null;
        if (!control || (active && active !== document.body)) return;
        (control.isConnected ? control : fallback?.current)?.focus();
    }, [busy, fallback]);
}
