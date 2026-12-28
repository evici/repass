import { Check, Copy } from 'lucide-react';
import { type ReactNode, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { cn } from '@/lib/utils';

type Field = HTMLInputElement | HTMLTextAreaElement;

/**
 * A read-only value with a copy button. multiline shows a textarea. copyLabel
 * names the button where a page has several; primary also shows that name.
 */
export function CopyField({
    label,
    value,
    multiline = false,
    copyLabel,
    primary = false,
    hint,
}: {
    label: string;
    value: string;
    multiline?: boolean;
    copyLabel?: string;
    primary?: boolean;
    hint?: ReactNode;
}) {
    const { t } = useTranslation();
    const id = useId();
    const hintId = useId();
    const field = useRef<Field | null>(null);
    const setField = (el: Field | null) => {
        field.current = el;
    };
    const [copied, setCopied] = useState(false);
    const [failed, setFailed] = useState(false);
    const copy = async () => {
        try {
            await navigator.clipboard.writeText(value);
            setFailed(false);
            setCopied(true);
            setTimeout(() => setCopied(false), 2000);
        } catch {
            setFailed(true);
            field.current?.focus();
            field.current?.select(); // ready to copy by hand
        }
    };
    const name = copyLabel ?? t('common.copy');
    const describedBy = hint ? hintId : undefined;
    return (
        <div className="grid gap-3">
            <Label htmlFor={id}>{label}</Label>
            <div className={cn('flex items-start gap-2', primary && 'max-sm:flex-col')}>
                {multiline ? (
                    <Textarea
                        id={id}
                        ref={setField}
                        readOnly
                        value={value}
                        aria-describedby={describedBy}
                        className="min-h-32 font-mono"
                    />
                ) : (
                    <Input
                        id={id}
                        ref={setField}
                        readOnly
                        value={value}
                        aria-describedby={describedBy}
                        className="font-mono"
                        onFocus={(e) => e.currentTarget.select()}
                    />
                )}
                <Button
                    type="button"
                    variant={primary ? 'default' : 'outline'}
                    size={primary ? 'default' : 'icon'}
                    className={cn(primary && 'max-sm:w-full')}
                    onClick={copy}
                    aria-label={primary ? undefined : name}
                >
                    {copied ? <Check /> : <Copy />}
                    {primary && name}
                </Button>
            </div>
            <p role="status" className={failed ? 'text-sm text-destructive' : 'sr-only'}>
                {failed ? t('common.copyFailed') : copied && t('common.copied')}
            </p>
            {hint && (
                <div id={hintId} className="text-sm text-muted-foreground">
                    {hint}
                </div>
            )}
        </div>
    );
}
