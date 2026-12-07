import { type ComponentProps, useId } from 'react';
import { ChevronDownIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuRadioGroup,
    DropdownMenuRadioItem,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';

/**
 * A select made of shadcn's DropdownMenu, named by the element labelId plus its value.
 * (A label's htmlFor would replace Radix's trigger id and hide the value from screen readers.) shadcn's Select (Radix Select) and a modal
 * menu lock page scroll by injecting <style> elements, which the server's CSP
 * (style-src 'self') blocks; a non-modal menu injects none.
 */
export function MenuSelect({
    labelId,
    value,
    onValueChange,
    options,
    className,
    ...props
}: Omit<ComponentProps<typeof Button>, 'id' | 'value' | 'onChange'> & {
    labelId: string;
    value: string;
    onValueChange: (value: string) => void;
    options: { value: string; label: string }[];
}) {
    const valueId = useId();
    return (
        <DropdownMenu modal={false}>
            <DropdownMenuTrigger asChild>
                <Button
                    variant="outline"
                    className={cn('justify-between font-normal', className)}
                    aria-labelledby={`${labelId} ${valueId}`}
                    {...props}
                >
                    <span id={valueId} className="truncate">
                        {options.find((o) => o.value === value)?.label}
                    </span>
                    <ChevronDownIcon className="text-muted-foreground" />
                </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent>
                <DropdownMenuRadioGroup value={value} onValueChange={onValueChange}>
                    {options.map((o) => (
                        <DropdownMenuRadioItem key={o.value} value={o.value}>
                            {o.label}
                        </DropdownMenuRadioItem>
                    ))}
                </DropdownMenuRadioGroup>
            </DropdownMenuContent>
        </DropdownMenu>
    );
}
