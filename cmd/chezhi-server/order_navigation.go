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

type adminReadQuery struct {
	url.Values
	order orderNavigation
}

type orderNavigation struct {
	ref, exact, search, channel, page string
	returnFilters                     url.Values
}

// oq, oc and op describe the originating order list. They never affect card
// selection. The gateway separately decides which routes may reach the origin.
func parseAdminReadQuery(method string, q url.Values) (adminReadQuery, bool) {
	result := adminReadQuery{Values: q}
	navigation := &result.order
	if q.Has("order_exact") {
		navigation.exact = q.Get("order_exact")
		return result, method == http.MethodGet && len(q) == 2 &&
			len(q["view"]) == 1 && q.Get("view") == "orders" &&
			len(q["order_exact"]) == 1 && validOrderNavigationRef(navigation.exact)
	}
	if q.Has("order_ref") {
		navigation.ref = q.Get("order_ref")
		if len(q["order_ref"]) != 1 || !validOrderNavigationRef(navigation.ref) {
			return result, false
		}
	}
	navigation.search = strings.TrimSpace(q.Get("oq"))
	if !validOrderSearch(navigation.search) {
		navigation.search = ""
	}
	navigation.channel = q.Get("oc")
	if !validOrderChannel(navigation.channel) {
		navigation.channel = ""
	}
	navigation.page = q.Get("op")
	if adminSection(q) != "cards" || !hasOrderListContext(q) {
		return result, true
	}
	if len(q["view"]) != 1 || q.Get("view") != "cards" || navigation.ref == "" {
		return result, false
	}
	for name, values := range q {
		if len(values) != 1 {
			return result, false
		}
		switch name {
		case "oq":
			if !validOrderSearch(values[0]) {
				return result, false
			}
		case "oc":
			if !validOrderChannel(values[0]) {
				return result, false
			}
		case "op":
			n, err := strconv.ParseInt(values[0], 10, 32)
			if err != nil || n < 1 || strconv.FormatInt(n, 10) != values[0] {
				return result, false
			}
		case "view", "order_ref":
		case "q", "status", "channel", "page", "ap", expiringWithinParam:
			if method != http.MethodGet || len(values[0]) > 128 {
				return result, false
			}
		default:
			return result, false
		}
	}
	navigation.returnFilters = cloneOrderListContext(q)
	return result, true
}

func validOrderSearch(value string) bool {
	return len(value) <= 80 && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func validOrderChannel(value string) bool {
	switch value {
	case "", "test", "wechat", "alipay":
		return true
	}
	return false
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

func cardOrderQuery(ref string, context url.Values) url.Values {
	query := cloneOrderListContext(context)
	query.Set("view", "cards")
	if ref != "" {
		query.Set("order_ref", ref)
	}
	return query
}

func (d Dashboard) CardActionURL() string {
	return orderLink(cardOrderQuery(d.OrderRef, d.CardOrderContext))
}

func (d Dashboard) cardFilterQuery() url.Values {
	query := cardOrderQuery(d.OrderRef, d.CardOrderContext)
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
