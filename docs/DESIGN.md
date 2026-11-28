# Design

The client is a Windows utility used alongside other desktop applications. Both light and dark environments are supported through a saved appearance preference.

Typography: Segoe UI Variable Text, Segoe UI, system sans-serif. Body 15px, supporting labels 13–14px, connection heading 34px. Sentence case; preserve protocol acronyms.

Color: restrained cool neutrals, green for connected status, red for errors. Semantic OKLCH variables define surfaces, text and borders separately for each theme.

Layout: persistent navigation, compact title bar, one connection action with a definition list, profile rows, single-column settings. Eight-pixel control corners and generous spacing between groups.

Motion: short state transitions only. Respect prefers-reduced-motion. No decorative glow or glass effects.
