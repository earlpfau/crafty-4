import json
import logging
import os
import typing as t

from app.classes.shared.console import Console

logger = logging.getLogger(__name__)


class Translation:
    def __init__(self, helper):
        self.helper = helper
        self.translations_path = os.path.join(
            self.helper.root_dir, "app", "translations"
        )
        self.cached_translation = None
        self.cached_translation_lang = None
        self.reported_missing = set()

    def get_language_file(self, language: str):
        return os.path.join(self.translations_path, str(language) + ".json")

    def translate(self, page, word, language, error=True):
        fallback_language = "en_EN"

        translated_word, problem = self.translate_inner(page, word, language)
        if not translated_word:
            problem = problem or f"word {word} is empty on page {page}"
            translated_word, fallback_problem = self.translate_inner(
                page, word, fallback_language
            )
            if translated_word and error and language != fallback_language:
                # A gap in this language only; English covers it.
                self.report_once(
                    logging.WARNING,
                    f"Translation File Warning: {problem} for lang {language}, "
                    f"using {fallback_language}",
                )
            problem = fallback_problem

        if translated_word:
            if isinstance(translated_word, dict):
                # JSON objects
                return json.dumps(translated_word)
            if isinstance(translated_word, str):
                # Basic strings
                return translated_word
            if hasattr(translated_word, "__iter__"):
                # Multiline strings
                return "\n".join(translated_word)
        problem = problem or f"word {word} is empty on page {page}"
        if error:
            self.report_once(
                logging.ERROR,
                f"Translation File Error: {problem} for lang {fallback_language}",
            )
            return "Error while getting translation"
        self.report_once(
            logging.WARNING,
            f"Translation File Warning: {problem} for lang {language}, "
            "showing the key instead",
        )
        return word

    def report_once(self, level, message):
        # Lookups run on every page render, so log each distinct problem once
        # per process instead of flooding the console and log file.
        if message in self.reported_missing:
            return
        self.reported_missing.add(message)
        logger.log(level, message)
        if level >= logging.CRITICAL:
            Console.critical(message)
        elif level >= logging.ERROR:
            Console.error(message)
        else:
            Console.warning(message)

    def translate_inner(self, page, word, language) -> t.Tuple[t.Any, str]:
        """Look up a word; return (value, None) or (None, what went wrong)."""
        language_file = self.get_language_file(language)
        try:
            if not self.cached_translation:
                with open(language_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.cached_translation = data
            elif self.cached_translation_lang != language:
                with open(language_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.cached_translation = data
                    self.cached_translation_lang = language
            else:
                data = self.cached_translation
        except Exception as e:
            self.report_once(
                logging.CRITICAL,
                f"Translation File Error: Unable to read {language_file} due to {e}",
            )
            return None, f"unable to read {language_file}"

        if not isinstance(data.get(page), dict):
            return None, f"page {page} does not exist"
        if word not in data[page]:
            return None, f"word {word} does not exist on page {page}"
        return data[page][word], None
