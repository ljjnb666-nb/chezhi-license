package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

func orderLink(query url.Values) string {
	return (&url.URL{Path: "/", RawQuery: query.Encode()}).String()
}

func exactOrderURL(ref string) string {
	if !validOrderNavigationRef(ref) {
		return ""
	}
	return orderLink(url.Values{"view": {"orders"}, "order_exact": {ref}})
}

func (c Card) OrderURL() string {
	return exactOrderURL(c.SaleRef)
}

func validOrderNavigationRef(ref string) bool {
	return utf8.ValidString(ref) && validOrderRef(ref)
}

// oq, oc and op describe the originating order list. They never affect card
// selection, and a mutation may carry them only on an exact-order card route.
func validOrderNavigation(method string, q url.Values) bool {
	if q.Has("order_exact") {
		return method == http.MethodGet && len(q) == 2 && len(q["view"]) == 1 &&
			q.Get("view") == "orders" && len(q["order_exact"]) == 1 &&
			validOrderNavigationRef(q.Get("order_exact"))
	}
	if adminSection(q) != "cards" || !hasOrderListContext(q) {
		return true
	}
	if len(q["view"]) != 1 || q.Get("view") != "cards" ||
		len(q["order_ref"]) != 1 || !validOrderNavigationRef(q.Get("order_ref")) {
		return false
	}
	for name, values := range q {
		if len(values) != 1 {
			return false
		}
		switch name {
		case "oq":
			if len(values[0]) > 80 || !utf8.ValidString(values[0]) || strings.ContainsRune(values[0], 0) {
				return false
			}
		case "oc":
			switch values[0] {
			case "", "test", "wechat", "alipay":
			default:
				return false
			}
		case "op":
			n, err := strconv.ParseInt(values[0], 10, 32)
			if err != nil || n < 1 || strconv.FormatInt(n, 10) != values[0] {
				return false
			}
		case "view", "order_ref":
		case "q", "status", "channel", "page", "ap", expiringWithinParam:
			if method != http.MethodGet || len(values[0]) > 128 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func hasOrderListContext(q url.Values) bool {
	return q.Has("oq") || q.Has("oc") || q.Has("op")
}

func (d Dashboard) OrderReturnURL() string {
	if !hasOrderListContext(d.CardOrderContext) {
		return exactOrderURL(d.OrderRef)
	}
	query := cloneOrderListContext(d.CardOrderContext)
	query.Set("view", "orders")
	return orderLink(query)
}

func cloneOrderListContext(context url.Values) url.Values {
	query := make(url.Values, 3)
	for _, key := range []string{"oq", "oc", "op"} {
		if context.Has(key) {
			query.Set(key, context.Get(key))
		}
	}
	return query
}

func (d Dashboard) cardOrderQuery() url.Values {
	query := cloneOrderListContext(d.CardOrderContext)
	query.Set("view", "cards")
	if d.OrderRef != "" {
		query.Set("order_ref", d.OrderRef)
	}
	return query
}

func (d Dashboard) CardActionURL() string {
	return orderLink(d.cardOrderQuery())
}

func (d Dashboard) cardFilterQuery() url.Values {
	query := d.cardOrderQuery()
	query.Set("q", d.Q)
	query.Set("channel", d.Channel)
	query.Set("status", d.Status)
	if d.ExpiringWithin != "" {
		query.Set(expiringWithinParam, d.ExpiringWithin)
	}
	return query
}

func (d Dashboard) StatusURL(status string) string {
	query := d.cardFilterQuery()
	query.Set("status", status)
	return orderLink(query)
}

func (d Dashboard) ExpiryURL() string {
	query := d.cardFilterQuery()
	if d.ExpiringWithin == "" {
		query.Set(expiringWithinParam, expiringWithinValue)
	} else {
		query.Del(expiringWithinParam)
	}
	return orderLink(query)
}
