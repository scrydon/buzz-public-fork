import type { Components } from "react-markdown";

const MARKDOWN_COMPONENT_SCHEMA_VERSION = "8";

type MarkdownComponentSet = { components: Components; variant: string };

/** Cache the finite component maps and the matching parsed-node variant key. */
export function createMarkdownComponentMapCache(
  createComponents: (
    interactive: boolean,
    mediaInset: boolean,
    blockCode: boolean,
  ) => Components,
) {
  const entries = new Map<string, MarkdownComponentSet>();
  return (
    interactive: boolean,
    leadingInlineContent: boolean,
    mediaInset: boolean,
    blockCode: boolean,
  ): MarkdownComponentSet => {
    const variant = `${MARKDOWN_COMPONENT_SCHEMA_VERSION}:${interactive ? "i" : ""}${leadingInlineContent ? "l" : ""}${mediaInset ? "m" : ""}${blockCode ? "c" : ""}`;
    let entry = entries.get(variant);
    if (!entry) {
      entry = {
        components: createComponents(interactive, mediaInset, blockCode),
        variant,
      };
      entries.set(variant, entry);
    }
    return entry;
  };
}
