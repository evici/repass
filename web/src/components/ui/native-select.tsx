import * as React from "react"
import { cn } from "cn"

// A styled native <select>. Radix Select injects <style> elements for its scroll lock,
// which the server's CSP (style-src 'self') blocks.
function NativeSelect({ className, ...props }: React.ComponentProps<"select">) {
  return (
    <select
      data-slot="native-select"
      className={cn(
        "h-8 rounded-lg border border-input bg-transparent px-2.5 py-1 text-base transition-colors outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 md:text-sm dark:bg-input/30 dark:scheme-dark",
        className
      )}
      {...props}
    />
  )
}

export { NativeSelect }
