package server

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/haptcha-com/haptcha-console/db"
)

// hostRow is a per-hostname traffic breakdown for the analytics panel.
type hostRow struct {
	Host     string
	N        int64
	Pass     int64
	Bots     int64
	Rate     string
	HumanPct int64 // passed share 0–100, drives the split bar
	WidthPct int64 // bar width as percent of the busiest hostname
}

// eventRow is one line in the recent-verifications log.
type eventRow struct {
	Time  string
	Pass  bool
	Score string
	Host  string
}

// binCount is one bucket of the score histogram (10 buckets over [0,1]).
type binCount struct {
	Label string // bucket lower bound: "0.0" … "0.9"
	N     int64
	Pct   int64 // bar height as percent of the fullest bucket
}

// siteStats is everything the analytics + event-log panels need for one site over a window.
type siteStats struct {
	Total    int
	Passes   int
	Fails    int
	PassRate string
	AvgScore string
	Daily    []dayCount
	DailyMax int64
	Hosts    []hostRow
	Events   []eventRow
	Hist     []binCount
	HistN    int64 // scored verifications behind the histogram
	FirstDay string
	LastDay  string
}

// allowedRanges bounds the date-range selector so a hand-typed ?range= can't ask for an
// unbounded scan.
func normRange(v string) int {
	switch v {
	case "7":
		return 7
	case "90":
		return 90
	default:
		return 30
	}
}

// computeSiteStats runs the windowed analytics queries for a site. Failures degrade to
// zero/empty rather than erroring the whole page — a stat panel is never load-bearing.
func computeSiteStats(ctx context.Context, pool *db.Pool, siteID int64, days int) siteStats {
	st := siteStats{PassRate: "—", AvgScore: "—"}
	win := fmt.Sprintf("%d days", days)

	var total, passes int
	var avg *float64
	if err := pool.QueryRow(ctx,
		`SELECT count(*), count(*) FILTER (WHERE outcome), avg(score)
		 FROM verifications WHERE site_id=$1 AND ts >= now() - $2::interval`,
		siteID, win).Scan(&total, &passes, &avg); err == nil {
		st.Total, st.Passes, st.Fails = total, passes, total-passes
		if total > 0 {
			st.PassRate = strconv.Itoa(passes*100/total) + "%"
		}
		if avg != nil {
			st.AvgScore = strconv.FormatFloat(*avg, 'f', 2, 64)
		}
	}

	// daily volume + pass split, for the stacked bar chart
	if rows, err := pool.Query(ctx,
		`SELECT date_trunc('day', ts)::date, count(*), count(*) FILTER (WHERE outcome)
		 FROM verifications WHERE site_id=$1 AND ts >= now() - $2::interval GROUP BY 1 ORDER BY 1`,
		siteID, win); err == nil {
		defer rows.Close()
		for rows.Next() {
			var day time.Time
			var n, pass int64
			if rows.Scan(&day, &n, &pass) == nil {
				st.Daily = append(st.Daily, dayCount{Day: day.Format("Jan 02"), N: n, Pass: pass})
				if n > st.DailyMax {
					st.DailyMax = n
				}
			}
		}
	}
	for i := range st.Daily {
		st.Daily[i].Fails = st.Daily[i].N - st.Daily[i].Pass
		if st.DailyMax > 0 {
			st.Daily[i].Pct = st.Daily[i].N * 100 / st.DailyMax
		}
		if st.Daily[i].N > 0 {
			st.Daily[i].PassOfN = st.Daily[i].Pass * 100 / st.Daily[i].N
		}
	}
	if n := len(st.Daily); n > 0 {
		st.FirstDay, st.LastDay = st.Daily[0].Day, st.Daily[n-1].Day
	}

	// top hostnames
	if rows, err := pool.Query(ctx,
		`SELECT hostname, count(*), count(*) FILTER (WHERE outcome)
		 FROM verifications WHERE site_id=$1 AND ts >= now() - $2::interval AND hostname <> ''
		 GROUP BY hostname ORDER BY 2 DESC LIMIT 8`, siteID, win); err == nil {
		defer rows.Close()
		for rows.Next() {
			var h hostRow
			if rows.Scan(&h.Host, &h.N, &h.Pass) == nil {
				h.Bots = h.N - h.Pass
				if h.N > 0 {
					h.Rate = strconv.FormatInt(h.Pass*100/h.N, 10) + "%"
					h.HumanPct = h.Pass * 100 / h.N
				}
				st.Hosts = append(st.Hosts, h)
			}
		}
		for i := range st.Hosts {
			if st.Hosts[0].N > 0 { // rows come sorted by N desc
				st.Hosts[i].WidthPct = st.Hosts[i].N * 100 / st.Hosts[0].N
			}
		}
	}

	// score histogram: 10 buckets over [0,1]; NULL scores (PoW-only) are excluded
	if rows, err := pool.Query(ctx,
		`SELECT width_bucket(least(score,0.9999), 0, 1, 10), count(*)
		 FROM verifications
		 WHERE site_id=$1 AND ts >= now() - $2::interval AND score IS NOT NULL GROUP BY 1`,
		siteID, win); err == nil {
		defer rows.Close()
		bins := make([]int64, 10)
		for rows.Next() {
			var b int
			var n int64
			if rows.Scan(&b, &n) == nil && b >= 1 && b <= 10 {
				bins[b-1] = n
				st.HistN += n
			}
		}
		var max int64
		for _, n := range bins {
			if n > max {
				max = n
			}
		}
		if st.HistN > 0 {
			for i, n := range bins {
				pct := int64(0)
				if max > 0 {
					pct = n * 100 / max
				}
				st.Hist = append(st.Hist, binCount{Label: "0." + strconv.Itoa(i), N: n, Pct: pct})
			}
		}
	}

	// recent events (latest, independent of the window)
	if rows, err := pool.Query(ctx,
		`SELECT ts, outcome, score, hostname FROM verifications
		 WHERE site_id=$1 ORDER BY ts DESC LIMIT 12`, siteID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var ts time.Time
			var pass bool
			var score *float64
			var host string
			if rows.Scan(&ts, &pass, &score, &host) == nil {
				e := eventRow{Time: ts.Format("Jan 02 15:04:05"), Pass: pass, Score: "—", Host: host}
				if score != nil {
					e.Score = strconv.FormatFloat(*score, 'f', 2, 64)
				}
				st.Events = append(st.Events, e)
			}
		}
	}
	return st
}

// overviewStats aggregates the last 30 days across every site the user can see, for the
// dashboard's metric tiles and combined timeline.
type overviewStats struct {
	Total    int64
	Humans   int64
	Bots     int64
	PassRate string
	Daily    []dayCount
	DailyMax int64
	FirstDay string
	LastDay  string
}

func computeOverviewStats(ctx context.Context, pool *db.Pool, siteIDs []int64) overviewStats {
	ov := overviewStats{PassRate: "—"}
	if len(siteIDs) == 0 {
		return ov
	}
	if err := pool.QueryRow(ctx,
		`SELECT count(*), count(*) FILTER (WHERE outcome)
		 FROM verifications WHERE site_id = ANY($1) AND ts >= now() - interval '30 days'`,
		siteIDs).Scan(&ov.Total, &ov.Humans); err == nil && ov.Total > 0 {
		ov.Bots = ov.Total - ov.Humans
		ov.PassRate = strconv.FormatInt(ov.Humans*100/ov.Total, 10) + "%"
	}
	if rows, err := pool.Query(ctx,
		`SELECT date_trunc('day', ts)::date, count(*), count(*) FILTER (WHERE outcome)
		 FROM verifications WHERE site_id = ANY($1) AND ts >= now() - interval '30 days'
		 GROUP BY 1 ORDER BY 1`, siteIDs); err == nil {
		defer rows.Close()
		for rows.Next() {
			var day time.Time
			var n, pass int64
			if rows.Scan(&day, &n, &pass) == nil {
				ov.Daily = append(ov.Daily, dayCount{Day: day.Format("Jan 02"), N: n, Pass: pass})
				if n > ov.DailyMax {
					ov.DailyMax = n
				}
			}
		}
	}
	for i := range ov.Daily {
		ov.Daily[i].Fails = ov.Daily[i].N - ov.Daily[i].Pass
		if ov.DailyMax > 0 {
			ov.Daily[i].Pct = ov.Daily[i].N * 100 / ov.DailyMax
		}
		if ov.Daily[i].N > 0 {
			ov.Daily[i].PassOfN = ov.Daily[i].Pass * 100 / ov.Daily[i].N
		}
	}
	if n := len(ov.Daily); n > 0 {
		ov.FirstDay, ov.LastDay = ov.Daily[0].Day, ov.Daily[n-1].Day
	}
	return ov
}

// sparkPoints renders 30 days of per-site volume as SVG polyline points in a 120×28 box
// (one query for all sites; sites with no traffic get a flat baseline).
func sparkPoints(ctx context.Context, pool *db.Pool, siteIDs []int64) map[int64]string {
	const w, h, days = 120.0, 28.0, 30
	out := make(map[int64]string, len(siteIDs))
	if len(siteIDs) == 0 {
		return out
	}
	counts := map[int64][]int64{} // site -> per-day counts, index 0 = oldest
	if rows, err := pool.Query(ctx,
		`SELECT site_id, (date_trunc('day', ts)::date - (now()::date - $2::int)), count(*)
		 FROM verifications WHERE site_id = ANY($1) AND ts >= now() - ($2 || ' days')::interval
		 GROUP BY 1, 2`, siteIDs, days-1); err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, idx, n int64
			if rows.Scan(&id, &idx, &n) == nil && idx >= 0 && idx < days {
				if counts[id] == nil {
					counts[id] = make([]int64, days)
				}
				counts[id][idx] = n
			}
		}
	}
	for _, id := range siteIDs {
		c := counts[id]
		if c == nil {
			continue // no traffic → template renders an em dash instead of a flat line
		}
		var max int64 = 1
		for _, n := range c {
			if n > max {
				max = n
			}
		}
		pts := ""
		for i, n := range c {
			x := float64(i) * w / float64(days-1)
			y := h - 2 - float64(n)*(h-4)/float64(max)
			pts += fmt.Sprintf("%.1f,%.1f ", x, y)
		}
		out[id] = pts
	}
	return out
}
