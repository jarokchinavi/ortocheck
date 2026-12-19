from orto.util import calculate_risk_score, get_logger, lazy_load_dep

from .base import Scanner

LOGGER = get_logger()
_lexicon = "vader_lexicon"


class Sentiment(Scanner):
    """
    A sentiment scanner based on the NLTK's SentimentIntensityAnalyzer. It is used to detect if a prompt
    has a sentiment score lower than the threshold, indicating a negative sentiment.
    """

    def __init__(self, *, threshold: float = -0.3, lexicon: str = _lexicon) -> None:
        """
        Initializes Sentiment with a threshold and a chosen lexicon.

        Parameters:
           threshold (float): Threshold for the sentiment score (from -1 to 1). Default is 0.3.
           lexicon (str): Lexicon for the SentimentIntensityAnalyzer. Default is 'vader_lexicon'.

        Raises:
           LookupError: the lexicon is not installed. Orto never downloads it at run time;
           install it once yourself (python -m nltk.downloader vader_lexicon).
        """

        nltk = lazy_load_dep("nltk")
        try:
            nltk.data.find(f"sentiment/{lexicon}.zip")
        except LookupError:
            raise LookupError(
                f"Sentiment needs the NLTK '{lexicon}' data, which is not installed. Orto does "
                f"not download it at run time; install it once: python -m nltk.downloader {lexicon}"
            ) from None

        sentiment = lazy_load_dep("nltk.sentiment", "nltk")
        self._sentiment_analyzer = sentiment.SentimentIntensityAnalyzer()
        self._threshold = threshold

    def scan(self, prompt: str) -> tuple[str, bool, float]:
        if not prompt:
            return prompt, True, -1.0

        sentiment_score = self._sentiment_analyzer.polarity_scores(prompt)
        sentiment_score_compound = sentiment_score["compound"]
        if sentiment_score_compound > self._threshold:
            LOGGER.debug(
                "Sentiment score is below the threshold",
                sentiment_score=sentiment_score_compound,
                threshold=self._threshold,
            )

            return prompt, True, 0.0

        LOGGER.warning(
            "Sentiment score is above the threshold",
            sentiment_score=sentiment_score_compound,
            threshold=self._threshold,
        )

        return (
            prompt,
            False,
            calculate_risk_score(abs(sentiment_score_compound), self._threshold),
        )
