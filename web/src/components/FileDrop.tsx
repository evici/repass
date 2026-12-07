import { FileIcon, Upload } from 'lucide-react';
import { type DragEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { formatBytes } from '@/lib/format';

/** Picks one file by drag and drop or the file chooser. */
export function FileDrop({ file, onChange }: { file?: File; onChange: (file?: File) => void }) {
    const { t, i18n } = useTranslation();
    const [over, setOver] = useState(false);
    const [several, setSeveral] = useState(false);

    const pick = (files: FileList | null) => {
        if (!files || files.length === 0) return;
        setSeveral(files.length > 1);
        if (files.length === 1) onChange(files[0]);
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
                <span className="min-w-0 flex-1 truncate" data-testid="file-name">
                    {file.name}
                </span>
                <span className="shrink-0 text-muted-foreground">
                    {formatBytes(file.size, i18n.language)}
                </span>
                <Button type="button" variant="ghost" size="sm" onClick={() => onChange(undefined)}>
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
                    'flex cursor-pointer flex-col items-center gap-1 rounded-md border border-dashed px-3 py-6 text-sm text-muted-foreground transition-colors hover:bg-muted/50 has-[:focus-visible]:border-ring has-[:focus-visible]:ring-1 has-[:focus-visible]:ring-ring/50',
                    over && 'border-primary bg-muted',
                )}
            >
                <Upload className="size-5" aria-hidden />
                <span>{t('create.dropFile')}</span>
                <input
                    id="file"
                    type="file"
                    className="sr-only"
                    onChange={(e) => {
                        pick(e.target.files);
                        e.target.value = ''; // choosing the same file again still fires change
                    }}
                />
            </label>
            {several && <p className="text-sm text-destructive">{t('create.oneFileOnly')}</p>}
        </div>
    );
}
