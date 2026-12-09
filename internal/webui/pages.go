package webui

import (
	"anubis/internal/store"
	"net/http"
	"sort"
	"strconv"
)

const historyPageSize = 50

type pageNavigation struct {
	Previous string
	Next     string
	Number   int
}

func pageNumber(r *http.Request, key string) int {
	n, err := strconv.Atoi(r.URL.Query().Get(key))
	if err != nil || n < 1 {
		return 1
	}
	return min(n, 1000000)
}

func navigation(r *http.Request, key string, number int, more bool) pageNavigation {
	page := pageNavigation{Number: number}
	url := *r.URL
	query := url.Query()
	if number > 1 {
		query.Set(key, strconv.Itoa(number-1))
		url.RawQuery = query.Encode()
		page.Previous = url.String()
	}
	if more {
		query.Set(key, strconv.Itoa(number+1))
		url.RawQuery = query.Encode()
		page.Next = url.String()
	}
	return page
}

func pageSlice[T any](items []T, page, size int) []T {
	start := min(len(items), (page-1)*size)
	return items[start:min(len(items), start+size)]
}

func paginateDetails(r *http.Request, data *viewData) {
	const size = 100
	page := pageNumber(r, "detail_page")
	data.MapTotal = len(data.Map)
	data.FindingTotal, data.AssetTotal, data.IssueTotal, data.FrontierTotal = len(data.Result.Findings), len(data.Result.AssetCoverage), len(data.Result.Issues), len(data.Result.Frontier)
	count := max(len(data.FindingRows), len(data.Map), len(data.Result.AssetCoverage), len(data.Result.Issues))
	data.DetailPage = navigation(r, "detail_page", page, count > page*size)
	data.FindingRows = pageSlice(data.FindingRows, page, size)
	data.Map = pageSlice(data.Map, page, size)
	data.AssetRows = pageSlice(data.Result.AssetCoverage, page, size)
	// Budget limits are easy to miss in large reports with repeated fetch errors.
	sort.SliceStable(data.Result.Issues, func(i, j int) bool {
		return data.Result.Issues[i].Stage == "budget" && data.Result.Issues[j].Stage != "budget"
	})
	data.IssueRows = pageSlice(data.Result.Issues, page, size)
}

func applyReportPage(r *http.Request, data *viewData, page store.ReportPage) {
	data.LargeReport = true
	data.FindingTotal, data.MapTotal, data.AssetTotal, data.IssueTotal, data.FrontierTotal = page.Findings, page.Endpoints, page.Assets, page.Issues, page.Frontier
	data.PendingReviews, data.ResumableGETs = page.Pending, page.Resumable
	data.AssetRows, data.IssueRows = page.Result.AssetCoverage, page.Result.Issues
	number := pageNumber(r, "detail_page")
	data.DetailPage = navigation(r, "detail_page", number, max(page.Selected, page.Endpoints, page.Assets, page.Issues, page.ToolRuns, page.ToolStages) > number*100)
	data.Notice = "Large report: records are read one page at a time. Totals describe saved records; downloads contain the complete report. Missing legacy asset summaries are not reconstructed from a partial page."
}
