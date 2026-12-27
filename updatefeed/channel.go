package updatefeed

import "time"

// PublicStable has a separate signature namespace and sequence history.
const PublicStable = "public-stable"

func SupportedChannel(channel string) bool {
	return channel == "stable" || channel == "internal" || channel == PublicStable
}

// PublicExpiry adds one Gregorian calendar year in UTC, clamping February 29
// to February 28, in agreement with DateTime.AddYears(1).
func PublicExpiry(issued time.Time) time.Time {
	issued = issued.UTC()
	if issued.Month() == time.February && issued.Day() == 29 {
		return issued.AddDate(1, 0, -1)
	}
	return issued.AddDate(1, 0, 0)
}

func validCatalogLifetime(c Catalog) bool {
	if c.Channel == PublicStable {
		return c.Schema == SelfSignedSchema && c.Expires.Equal(PublicExpiry(c.Issued))
	}
	return c.Expires.Sub(c.Issued) <= 7*24*time.Hour
}
