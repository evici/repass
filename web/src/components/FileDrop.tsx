import { FileIcon, Upload } from 'lucide-react';
import { type DragEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { formatBytes } from '@/lib/format';

/**
 * Picks one file by drag and drop or the file chooser. describedBy is the id of
 * a hint, errorId that of an error about the file. Such an error moves the
 * focus to the Remove button, whose id is remove-file.
 */
export function FileDrop({
    file,
    onChange,
    describedBy,
    errorId,
}: {
    file?: File;
    onChange: (file?: File) => void;
    describedBy?: string;
    errorId?: string;
}) {
    const { t, i18n } = useTranslation();
    const nameId = useId();
    const [over, setOver] = useState(false);
    const [several, setSeveral] = useState(false);
    // Choosing and removing replace the control just used; its successor takes the focus.
    const [used, setUsed] = useState(false);

    const change = (next?: File) => {
        setUsed(true);
        onChange(next);
    };
    const pick = (files: FileList | null) => {
        if (!files || files.length === 0) return;
        setSeveral(files.length > 1);
        if (files.length === 1) change(files[0]);
    };
    const drop = (e: DragEvent) => {
        e.preventDefault();
        setOver(false);
        pick(e.dataTransfer.files);
    };

    if (file) {
        return (
            <div className="flex items-center gap-3 rounded-md border px-3 py-2 text-sm">
                <FileIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                <span id={nameId} className="min-w-0 flex-1 truncate" data-testid="file-name">
                    {file.name}
                </span>
                <span className="shrink-0 text-muted-foreground">
                    {formatBytes(file.size, i18n.language)}
                </span>
                <Button
                    id="remove-file"
                    type="button"
                    variant="ghost"
                    size="sm"
                    autoFocus={used}
                    aria-describedby={errorId ? `${nameId} ${errorId}` : nameId}
                    onClick={() => change(undefined)}
                >
                    {t('create.removeFile')}
                </Button>
            </div>
        );
    }
    return (
        <div className="grid gap-3">
            <label
                htmlFor="file"
                onDragOver={(e) => {
                    e.preventDefault();
                    setOver(true);
                }}
                onDragLeave={() => setOver(false)}
                onDrop={drop}
                className={cn(
                    'flex cursor-pointer flex-col items-center gap-1 rounded-md border border-dashed px-3 py-4 text-center text-sm text-muted-foreground transition-colors hover:bg-muted/50 has-[:focus-visible]:border-ring has-[:focus-visible]:ring-1 has-[:focus-visible]:ring-ring/50 sm:py-6',
                    over && 'border-primary bg-muted',
                )}
            >
                <Upload className="size-5" aria-hidden />
                <span>{t('create.dropFile')}</span>
                <input
                    id="file"
                    type="file"
                    className="sr-only"
                    autoFocus={used}
                    aria-describedby={describedBy}
                    onChange={(e) => {
                        pick(e.target.files);
                        e.target.value = ''; // choosing the same file again still fires change
                    }}
                />
            </label>
            {several && (
                <p role="alert" className="text-sm text-destructive">
                    {t('create.oneFileOnly')}
                </p>
            )}
        </div>
    );
}
