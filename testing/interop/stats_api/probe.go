// Build from /root/Xray-core; this imports the actual primary service and manager.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	appstats "github.com/xtls/xray-core/app/stats"
	command "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

var checks int

func check(ok bool, detail interface{}) {
	if !ok {
		panic(fmt.Sprint(detail))
	}
	checks++
}
func counters() map[string]int64 {
	return map[string]int64{
		"plain": -7, "": math.MaxInt64, "你好%\n": math.MinInt64,
		"user>>>alice>>>traffic>>>uplink": 11, "user>>>alice>>>traffic>>>downlink": 22,
		"user>>>bob>>>traffic>>>uplink": 33, "user>>>bob>>>traffic>>>downlink": 44,
		"user>>>offline>>>traffic>>>uplink": 55, "strang>odd>>>traffic>>>uplink": 66,
		"xxxxxxx>>>traffic>>>uplink": 77,
	}
}
func large(i int) string { return fmt.Sprintf("large>>>%03d>>>%s", i, strings.Repeat("x", 512)) }
func seed(m *appstats.Manager) {
	for name, value := range counters() {
		c, err := m.RegisterCounter(name)
		must(err)
		c.Set(value)
	}
	for i := 0; i < 256; i++ {
		c, err := m.RegisterCounter(large(i))
		must(err)
		c.Set(int64(i))
	}
	for name, ips := range map[string][]string{
		"user>>>alice>>>online": {"192.0.2.1", "192.0.2.1", "2001:db8::1"},
		"user>>>bob>>>online":   {}, "user>>>offline>>>online": {"127.0.0.1", "[::1]"},
		"other>>>odd>>>online": {"::ffff:192.0.2.9"}, "literal": {"::1"},
	} {
		om, err := m.RegisterOnlineMap(name)
		must(err)
		for _, ip := range ips {
			om.AddIP(ip)
		}
	}
}
func main() {
	mode := flag.String("mode", "client", "")
	address := flag.String("api", "", "")
	flag.Parse()
	if *mode == "server" {
		out := os.Stdout
		null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		must(err)
		os.Stdout = null
		m, err := appstats.NewManager(context.Background(), &appstats.Config{})
		must(err)
		seed(m)
		must(m.Start())
		os.Stdout = out
		null.Close()
		defer m.Close()
		server := grpc.NewServer()
		service := command.NewStatsServer(m)
		command.RegisterStatsServiceServer(server, service)
		alias := command.StatsService_ServiceDesc
		alias.ServiceName = "v2ray.core.app.stats.command.StatsService"
		server.RegisterService(&alias, service)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		must(err)
		must(json.NewEncoder(os.Stdout).Encode(map[string]string{"api": listener.Addr().String()}))
		must(server.Serve(listener))
		return
	}
	connection, err := grpc.NewClient(*address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(err)
	defer connection.Close()
	expected := counters()
	invoke := func(prefix, method string, request, response proto.Message) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		must(connection.Invoke(ctx, prefix+method, request, response))
		checks++
	}
	for _, prefix := range []string{"/xray.app.stats.command.StatsService/", "/v2ray.core.app.stats.command.StatsService/"} {
		for _, method := range []string{"GetStats", "GetStatsOnline", "GetStatsOnlineIpList"} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := connection.Invoke(ctx, prefix+method, &command.GetStatsRequest{Name: "missing%你好\n", Reset_: true}, &command.GetStatsResponse{})
			cancel()
			check(status.Code(err) == codes.NotFound && status.Convert(err).Message() == "missing%你好\n not found.", err)
		}
		query := &command.QueryStatsResponse{}
		invoke(prefix, "QueryStats", &command.QueryStatsRequest{Pattern: "large>>>"}, query)
		check(len(query.Stat) == 256, len(query.Stat))
		seenLarge := make(map[int64]bool)
		for _, stat := range query.Stat {
			check(strings.HasPrefix(stat.Name, "large>>>") && stat.Value >= 0 && stat.Value < 256, stat)
			check(!seenLarge[stat.Value] && stat.Name == large(int(stat.Value)), stat)
			seenLarge[stat.Value] = true
		}
		query = &command.QueryStatsResponse{}
		invoke(prefix, "QueryStats", &command.QueryStatsRequest{Pattern: "LARGE>>>"}, query)
		check(len(query.Stat) == 0, query)
		all := &command.GetAllOnlineUsersResponse{}
		invoke(prefix, "GetAllOnlineUsers", &command.GetAllOnlineUsersRequest{}, all)
		sort.Strings(all.Users)
		check(reflect.DeepEqual(all.Users, []string{"literal", "other>>>odd>>>online", "user>>>alice>>>online"}), all)
		online := &command.GetStatsResponse{}
		invoke(prefix, "GetStatsOnline", &command.GetStatsRequest{Name: "user>>>alice>>>online", Reset_: true}, online)
		check(online.Stat.Name == "user>>>alice>>>online" && online.Stat.Value == 2, online)
		empty := &command.GetStatsResponse{}
		invoke(prefix, "GetStatsOnline", &command.GetStatsRequest{Name: "user>>>bob>>>online"}, empty)
		check(empty.Stat.Name == "user>>>bob>>>online" && empty.Stat.Value == 0, empty)
		emptyIPs := &command.GetStatsOnlineIpListResponse{}
		invoke(prefix, "GetStatsOnlineIpList", &command.GetStatsRequest{Name: "user>>>bob>>>online"}, emptyIPs)
		check(emptyIPs.Name == "user>>>bob>>>online" && len(emptyIPs.Ips) == 0, emptyIPs)
		ips := &command.GetStatsOnlineIpListResponse{}
		invoke(prefix, "GetStatsOnlineIpList", &command.GetStatsRequest{Name: "user>>>alice>>>online", Reset_: true}, ips)
		check(ips.Name == "user>>>alice>>>online" && len(ips.Ips) == 2, ips)
		for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
			seen, ok := ips.Ips[ip]
			check(ok && seen > time.Now().Unix()-120 && seen <= time.Now().Unix(), ips)
		}
		for _, include := range []bool{false, true} {
			users := &command.GetUsersStatsResponse{}
			invoke(prefix, "GetUsersStats", &command.GetUsersStatsRequest{IncludeTraffic: include, Reset_: !include}, users)
			check(len(users.Users) == 3, users)
			seen := map[string]bool{}
			for _, user := range users.Users {
				seen[user.Email] = true
				check(len(user.Ips) > 0, user)
				for _, ip := range user.Ips {
					check(ip.LastSeen > time.Now().Unix()-120 && ip.LastSeen <= time.Now().Unix(), ip)
					if user.Email == "alice" {
						check(ips.Ips[ip.Ip] == ip.LastSeen && len(user.Ips) == len(ips.Ips), user)
					}
				}
				if !include {
					check(user.Traffic == nil, user)
					continue
				}
				check(user.Traffic != nil, user)
				up, down := int64(0), int64(0)
				switch user.Email {
				case "alice":
					up = expected["user>>>alice>>>traffic>>>uplink"]
					down = expected["user>>>alice>>>traffic>>>downlink"]
				case "odd":
					up = expected["strang>odd>>>traffic>>>uplink"]
				case "":
					up = expected["xxxxxxx>>>traffic>>>uplink"]
				default:
					panic(user.Email)
				}
				check(user.Traffic.Uplink == up && user.Traffic.Downlink == down, user)
			}
			check(seen["alice"] && seen["odd"] && seen[""], seen)
		}
		users := &command.GetUsersStatsResponse{}
		invoke(prefix, "GetUsersStats", &command.GetUsersStatsRequest{IncludeTraffic: true, Reset_: true}, users)
		for _, key := range []string{"user>>>alice>>>traffic>>>uplink", "user>>>alice>>>traffic>>>downlink", "strang>odd>>>traffic>>>uplink", "xxxxxxx>>>traffic>>>uplink"} {
			expected[key] = 0
		}
		for name, value := range expected {
			response := &command.GetStatsResponse{}
			invoke(prefix, "GetStats", &command.GetStatsRequest{Name: name}, response)
			check(response.Stat.Name == name && response.Stat.Value == value, response)
		}
		response := &command.GetStatsResponse{}
		invoke(prefix, "GetStats", &command.GetStatsRequest{Name: "plain", Reset_: true}, response)
		check(response.Stat.Value == expected["plain"], response)
		expected["plain"] = 0
		query = &command.QueryStatsResponse{}
		invoke(prefix, "QueryStats", &command.QueryStatsRequest{Pattern: "bob", Reset_: true}, query)
		check(len(query.Stat) == 2, query)
		for _, stat := range query.Stat {
			check(stat.Value == expected[stat.Name], stat)
			expected[stat.Name] = 0
		}
		query = &command.QueryStatsResponse{}
		invoke(prefix, "QueryStats", &command.QueryStatsRequest{}, query)
		check(len(query.Stat) == len(expected)+256, len(query.Stat))
		seenAll := make(map[string]bool)
		for _, stat := range query.Stat {
			if strings.HasPrefix(stat.Name, "large>>>") {
				check(seenLarge[stat.Value] && stat.Name == large(int(stat.Value)) && !seenAll[stat.Name], stat)
			} else {
				value, ok := expected[stat.Name]
				check(ok && stat.Value == value && !seenAll[stat.Name], stat)
			}
			seenAll[stat.Name] = true
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := connection.Invoke(ctx, prefix+"Missing", &command.GetAllOnlineUsersRequest{}, &command.GetAllOnlineUsersResponse{})
		cancel()
		check(status.Code(err) == codes.Unimplemented, err)
	}
	fmt.Printf("Stats API: %d canonical query/reset/online/users/aliases/error/large-response checks passed\n", checks)
}
