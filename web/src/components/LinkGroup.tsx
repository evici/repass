import { Lock, Send } from 'lucide-react';
import { type ReactNode, useId } from 'react';
import { cn } from '@/lib/utils';

/** Links to give away, or links to keep; named so that they aren't mixed up. */
export function LinkGroup({
    kind,
    title,
    children,
}: {
    kind: 'send' | 'keep';
    title: string;
    children: ReactNode;
}) {
    const id = useId();
    const Icon = kind === 'send' ? Send : Lock;
    return (
        <section
            aria-labelledby={id}
            className={cn('grid gap-4', kind === 'keep' && 'border-t pt-6')}
        >
            <h3 id={id} className="flex items-center gap-2 font-medium">
                <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                {title}
            </h3>
            {children}
        </section>
    );
}
