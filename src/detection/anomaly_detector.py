"""
SOC-CoPilot - Anomaly Detection Module

Member 2:
Detect unusual security events using Isolation Forest.

Input:
    Preprocessed DataFrame from Member 1

Output:
    Original alert information
    anomaly_prediction
    anomaly_score
"""

import pandas as pd
from sklearn.ensemble import IsolationForest


# Columns that are metadata and must NOT be used as model features
METADATA_COLUMNS = [
    "alert_id",
    "event_type",
    "label"
]


def get_feature_columns(df: pd.DataFrame) -> list:
    """
    Identify the columns that should be given to the ML model.

    Metadata columns such as alert_id, event_type and label
    are excluded.
    """

    feature_columns = [
        column for column in df.columns
        if column not in METADATA_COLUMNS
    ]

    if not feature_columns:
        raise ValueError("No feature columns found in the DataFrame.")

    return feature_columns


def train_anomaly_detector(
    df: pd.DataFrame,
    contamination: str = "auto",
    n_estimators: int = 100,
    random_state: int = 42
) -> IsolationForest:
    """
    Train an Isolation Forest anomaly detection model.

    Parameters:
        df:
            Preprocessed training DataFrame.

        contamination:
            Expected proportion of anomalies.
            "auto" lets Isolation Forest determine the threshold.

        n_estimators:
            Number of trees in the forest.

        random_state:
            Makes the result reproducible.

    Returns:
        Trained IsolationForest model.
    """

    feature_columns = get_feature_columns(df)

    X = df[feature_columns]

    # Make sure all model features are numeric
    if not all(pd.api.types.is_numeric_dtype(X[column])
               for column in feature_columns):
        raise ValueError("All model features must be numeric.")

    model = IsolationForest(
        n_estimators=n_estimators,
        contamination=contamination,
        random_state=random_state
    )

    model.fit(X)

    return model


def predict_anomalies(
    model: IsolationForest,
    df: pd.DataFrame
) -> pd.DataFrame:
    """
    Predict whether each security event is normal or anomalous.

    Isolation Forest prediction:
        1  -> normal / inlier
       -1  -> anomaly / outlier

    Returns a copy of the input DataFrame with
    an additional anomaly_prediction column.
    """

    feature_columns = get_feature_columns(df)

    X = df[feature_columns]

    predictions = model.predict(X)

    result = df.copy()

    result["anomaly_prediction"] = model.predict(X)

    result["anomaly_score"] = -model.decision_function(X)

    return result


def calculate_anomaly_score(
    model: IsolationForest,
    df: pd.DataFrame
) -> pd.DataFrame:
    """
    Calculate an anomaly score for every security event.

    Higher anomaly_score = more anomalous.

    This is created by reversing sklearn's decision_function
    convention, where lower values indicate more abnormal data.
    """

    feature_columns = get_feature_columns(df)

    X = df[feature_columns]

    anomaly_scores = -model.decision_function(X)

    result = df.copy()

    result["anomaly_score"] = anomaly_scores

    return result


def detect_anomalies(
    model: IsolationForest,
    df: pd.DataFrame
) -> pd.DataFrame:
    """
    Run the complete anomaly detection process.

    Output contains:
        - original alert information
        - anomaly prediction
        - anomaly score
    """

    result = predict_anomalies(model, df)

    result["anomaly_score"] = (
        -model.decision_function(df[get_feature_columns(df)])
    )

    return result


if __name__ == "__main__":
    print("Anomaly detection module loaded successfully.")
    print("Use train_anomaly_detector() to train the model.")
