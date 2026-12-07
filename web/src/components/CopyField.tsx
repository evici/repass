import { Check, Copy } from 'lucide-react';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';

/** A read-only value with a copy button. multiline shows a textarea. */
export function CopyField({
    label,
    value,
    multiline = false,
}: {
    label: string;
    value: string;
    multiline?: boolean;
}) {
    const { t } = useTranslation();
    const id = useId();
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
        }
    };
    return (
        <div className="grid gap-3">
            <Label htmlFor={id}>{label}</Label>
            <div className="flex items-start gap-2">
                {multiline ? (
                    <Textarea id={id} readOnly value={value} className="min-h-32 font-mono" />
                ) : (
                    <Input
                        id={id}
                        readOnly
                        value={value}
                        className="font-mono"
                        onFocus={(e) => e.currentTarget.select()}
                    />
                )}
                <Button
                    type="button"
                    variant="outline"
                    size="icon"
                    onClick={copy}
                    aria-label={copied ? t('common.copied') : t('common.copy')}
                >
                    {copied ? <Check /> : <Copy />}
                </Button>
            </div>
            {failed && <p className="text-sm text-destructive">{t('common.copyFailed')}</p>}
        </div>
    );
}
