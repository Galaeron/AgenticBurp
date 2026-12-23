"""Client calls whose URL is an expression: route, method and body field names."""
import time
import unittest

from harness.js_call_parser import client_calls
from harness.js_endpoint_extractor import extract_call_shapes, extract_endpoints


def shapes(js):
    return {(s.method, s.path) for s in extract_call_shapes(js)}


def paths(js):
    return extract_endpoints(js, "http://t.test/").same_origin_paths


class ExpressionUrlTests(unittest.TestCase):
    CASES = (
        ("template base", 'fetch(`${API}/api/users/${id}`,{method:"DELETE"})',
         "DELETE", "/api/users/{id}"),
        ("concatenated base", 'fetch(API+"/api/orders",{method:"POST"})', "POST", "/api/orders"),
        ("options object", 'axios({url:"/api/export",method:"post"})', "POST", "/api/export"),
        ("options reversed", 'axios({method:"put",url:`/api/profile/${id}`})',
         "PUT", "/api/profile/{id}"),
        ("jquery type", '$.ajax({url:"/api/legacy",type:"POST"})', "POST", "/api/legacy"),
        ("relative client", 'api.post("v1/accounts/transfer",b)', "POST", "/v1/accounts/transfer"),
        ("ts generic", "this.http.post<Order[]>(`${this.base}/orders/${o}`,b)", "POST", "/orders/{id}"),
        ("method first", 'client.request("PATCH","/api/patchme")', "PATCH", "/api/patchme"),
        ("nested options", 'fetch("/api/q",{headers:{a:1},method:"PUT"})', "PUT", "/api/q"),
        ("base url", 'const c=axios.create({baseURL:"/api/v2"});c.post("/me",b)', "POST", "/api/v2/me"),
    )

    def test_method_and_route_are_read(self):
        for name, js, method, path in self.CASES:
            with self.subTest(name):
                self.assertIn((method, path), shapes(js))
                self.assertIn(path, paths(js))

    def test_a_route_with_only_a_read_is_still_an_endpoint(self):
        self.assertIn("/api/teams/{id}/members", paths("fetch(`${API}/api/teams/${t}/members`)"))

    def test_both_methods_of_a_ternary(self):
        js = 'fetch(`/api/items/${id}`,{method:id?"PUT":"POST"})'
        self.assertEqual({("PUT", "/api/items/{id}"), ("POST", "/api/items/{id}")}, shapes(js))

    def test_a_read_is_kept_beside_a_write(self):
        js = 'fetch("/api/orders");fetch("/api/orders",{method:"POST"})'
        self.assertEqual({("GET", "/api/orders"), ("POST", "/api/orders")}, shapes(js))

    def test_body_field_names(self):
        js = ('fetch(A+"/api/orders",{method:"POST",body:JSON.stringify('
              '{sku:a,qty:n,"coupon-code":c,...rest,items:[{x:1}],note})})')
        (shape,) = extract_call_shapes(js)
        self.assertEqual(("sku", "qty", "coupon-code", "items", "note"), shape.fields)

    def test_query_names_are_kept(self):
        found = extract_endpoints('n.get("/api/search?q="+e)', "http://t.test/")
        self.assertIn("/api/search?q=1", found.paths_with_query)


class NotARequestTests(unittest.TestCase):
    def test_nothing_is_guessed(self):
        for js in ('fetch(e,{method:"POST"})',            # URL held in a variable
                   'h.get("content-type");cache.delete("a/b")',
                   'get("/x")',                           # no receiver
                   'fetch("https://other.test/api/x",{method:"POST"})',
                   'app.post("/server/route",h)',          # a server definition
                   'fetch(a?b:c)', 'fetch(', 'fetch(`${', 'fetch("/api/x', ''):
            with self.subTest(js):
                self.assertEqual((), client_calls(js))

    def test_an_unreadable_method_is_not_a_read(self):
        self.assertIsNone(client_calls('fetch("/api/z",opts)')[0].method)
        self.assertIsNone(client_calls('fetch("/api/z",{...opts})')[0].method)
        self.assertEqual(set(), shapes('fetch("/api/z",{method:m})'))

    def test_hostile_script_is_bounded(self):
        start = time.monotonic()
        client_calls("fetch(" * 200_000)
        client_calls(".get(`${" * 50_000)
        self.assertLess(time.monotonic() - start, 20)


if __name__ == "__main__":
    unittest.main()
