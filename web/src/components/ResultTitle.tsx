import { type ReactNode, useLayoutEffect, useRef } from 'react';
import { CardTitle } from '@/components/ui/card';

/**
 * The title of a card that replaces what the user just acted on. It takes the
 * focus, so screen readers announce it and Tab continues inside the card.
 */
export function ResultTitle({ children }: { children: ReactNode }) {
    const title = useRef<HTMLDivElement>(null);
    useLayoutEffect(() => title.current?.focus(), []);
    return (
        <CardTitle ref={title} role="heading" aria-level={2} tabIndex={-1} className="outline-none">
            {children}
        </CardTitle>
    );
}
