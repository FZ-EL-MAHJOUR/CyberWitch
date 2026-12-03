"""Internationalisation: English (default) and French.

Usage
    from cyberwitch.i18n import _, N_
    _("Protection active")                       -> translated now
    _("Analyse de « {name} »", name=file_name)    -> translated + formatted
    LABEL = N_("Dangereux")                       -> marked for translation, translated later
                                                    with _(LABEL)

Source strings are written in French (the language of the original CyberWitch
specification); ``cyberwitch/locales/en.py`` gives the English version.
``tests/test_i18n.py`` checks that every marked string has an English
translation with the same placeholders.

The Halloween alert titles ("A haunted website detected!"...) are written in
English in the source, exactly like in the design document, so they stay in
English in both languages.
"""
from __future__ import annotations

from .locales import en

DEFAULT_LANGUAGE = "en"
LANGUAGES = {"en": "English", "fr": "Français"}

_CATALOGS: dict[str, dict[str, str]] = {"en": en.MESSAGES, "fr": {}}
_current = DEFAULT_LANGUAGE


def set_language(code: str) -> None:
    global _current
    _current = code if code in LANGUAGES else DEFAULT_LANGUAGE


def language() -> str:
    return _current


def N_(text: str) -> str:  # noqa: N802 (gettext convention)
    """Mark a string for translation without translating it yet."""
    return text


def _(text: str, **values) -> str:
    """Translate *text* into the current language and fill its {placeholders}."""
    translated = _CATALOGS.get(_current, {}).get(text, text)
    if values:
        try:
            return translated.format(**values)
        except (KeyError, IndexError, ValueError):
            return text.format(**values)
    return translated
