def parcel_band(grams):
    """Band 1 up to and including 500 g, band 2 up to and including 2000 g, else 3."""
    if grams <= 500:
        return 1
    if grams <= 2000:
        return 2
    return 3
