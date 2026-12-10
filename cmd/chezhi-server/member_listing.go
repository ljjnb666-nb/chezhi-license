package main

import (
	"net/url"
	"strconv"
)

const memberPageSize = 20

func memberPageQuery(q url.Values) (int,bool) {
	if !q.Has("page") {return 1,true}
	values:=q["page"]
	if len(values)!=1{return 0,false}
	n,err:=strconv.Atoi(values[0])
	if err!=nil||n<1||n>6||strconv.Itoa(n)!=values[0]{return 0,false}
	return n,true
}

type memberListing struct {
	Rows []Member
	Owner bool
	Page, Pages, Count int
	Prev, Next string
}

// Member accounts already come from the authenticated, sorted and bounded
// (100 member) snapshot. Paginate that snapshot on the server, not in DOM.
// The owner occupies the first position in the list.
func (v View) MemberListing() memberListing {
	members:=v.Principal.Members
	count:=len(members)+1
	pages:=(count+memberPageSize-1)/memberPageSize
	number:=v.MemberPageNumber
	if number<1{number=1}
	if number>pages{number=pages}
	start:=(number-1)*memberPageSize
	end:=start+memberPageSize
	if end>count{end=count}
	first:=start-1
	if first<0{first=0}
	out:=memberListing{Rows:members[first:end-1],Owner:start==0,Page:number,Pages:pages,Count:count}
	if number>1{out.Prev="/?view=members&page="+strconv.Itoa(number-1)+"#members-list"}
	if number<pages{out.Next="/?view=members&page="+strconv.Itoa(number+1)+"#members-list"}
	return out
}
