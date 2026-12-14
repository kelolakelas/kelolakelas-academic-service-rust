use serde_json::{Value, json};
use std::collections::HashMap;
use uuid::Uuid;

pub struct Params(HashMap<String, String>);

impl Params {
    pub fn parse(raw: Option<String>) -> Self {
        let mut params = HashMap::new();
        for (key, value) in
            url::form_urlencoded::parse(raw.as_deref().unwrap_or_default().as_bytes())
        {
            params
                .entry(key.into_owned())
                .or_insert_with(|| value.into_owned());
        }
        Self(params)
    }

    pub fn get(&self, key: &str) -> &str {
        self.0.get(key).map(String::as_str).unwrap_or_default()
    }

    /// Whether the key is present at all (Gin `GetQuery`), even with an empty value.
    pub fn contains(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    fn optional<T: std::str::FromStr>(
        &self,
        key: &str,
        message: &'static str,
    ) -> Result<Option<T>, &'static str> {
        match self.get(key) {
            "" => Ok(None),
            value => value.parse().map(Some).map_err(|_| message),
        }
    }
}

pub struct Page<'a> {
    pub number: i64,
    pub size: i64,
    pub search: &'a str,
}

impl<'a> Page<'a> {
    pub fn parse(
        params: &'a Params,
        search_error: Option<&'static str>,
    ) -> Result<Self, &'static str> {
        let message = "Invalid pagination";
        let number = params.optional("page", message)?.unwrap_or(1);
        let size = params.optional("page_size", message)?.unwrap_or(20);
        if !(1..=1000).contains(&number) || !(1..=100).contains(&size) {
            return Err(message);
        }
        let search = params.get("search");
        if let Some(error) = search_error
            && search.chars().count() > 255
        {
            return Err(error);
        }
        Ok(Self {
            number,
            size,
            search,
        })
    }

    pub fn offset(&self) -> i64 {
        (self.number - 1) * self.size
    }

    pub fn result(&self, items: Vec<Value>, total: i64) -> Value {
        json!({"items": items, "pagination": {"page": self.number, "page_size": self.size,
            "total_items": total, "total_pages": (total / self.size) + i64::from(total % self.size != 0)}})
    }
}

pub fn like(search: &str) -> String {
    let mut pattern = String::from("%");
    for c in search.chars() {
        if matches!(c, '\\' | '%' | '_') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push('%');
    pattern
}

pub struct CatalogQuery<'a> {
    pub page: Page<'a>,
    pub location: Option<(f64, f64)>,
    pub radius: f64,
    pub category: Option<Uuid>,
    pub tenant: Option<Uuid>,
    pub kind: &'a str,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub order: &'static str,
}

impl<'a> CatalogQuery<'a> {
    pub fn parse(params: &'a Params) -> Result<Self, &'static str> {
        let page = Page::parse(params, Some("Invalid search"))?;
        let lat = params.optional::<f64>("latitude", "Invalid coordinates")?;
        let lon = params.optional::<f64>("longitude", "Invalid coordinates")?;
        let category = params.optional("category_id", "Invalid category_id")?;
        let tenant = params.optional("tenant_id", "Invalid tenant_id")?;
        let min = params.optional::<i64>("min_price", "Invalid min_price")?;
        let max = params.optional::<i64>("max_price", "Invalid max_price")?;
        let radius = params
            .optional::<f64>("radius_km", "Invalid radius")?
            .unwrap_or(25.0);
        let kind = params.get("type");
        let invalid = "Failed to fetch public classes";
        let location = match (lat, lon) {
            (None, None) => None,
            (Some(lat), Some(lon))
                if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) =>
            {
                Some((lat, lon))
            }
            _ => return Err(invalid),
        };
        if !(radius > 0.0 && radius <= 100.0)
            || !matches!(kind, "" | "private" | "group")
            || min.is_some_and(|v| v < 0)
            || max.is_some_and(|v| v < 0)
            || min.zip(max).is_some_and(|(min, max)| min > max)
        {
            return Err(invalid);
        }
        let order = match params.get("sort") {
            "" | "newest" => "c.created_at DESC",
            "distance_asc" => "distance_km ASC",
            "name_asc" => "c.name ASC",
            "price_asc" => "c.price ASC",
            "price_desc" => "c.price DESC",
            _ => return Err(invalid),
        };
        Ok(Self {
            page,
            location,
            radius,
            category,
            tenant,
            kind,
            min,
            max,
            order,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pagination_and_literal_search() {
        let params = Params::parse(Some("page=2&page=3&page_size=100&search=%25_".into()));
        let page = Page::parse(&params, Some("Invalid search")).unwrap();
        assert_eq!(page.offset(), 100);
        assert_eq!(page.result(vec![], 101)["pagination"]["total_pages"], 2);
        assert_eq!(like(page.search), r"%\%\_%");
        assert_eq!(like(r"\%_"), r"%\\\%\_%");
    }

    #[test]
    fn catalog_validates_coordinates_and_prices_before_policy() {
        for query in [
            "latitude=-6.2",
            "latitude=NaN&longitude=0",
            "page=1001",
            "min_price=2&max_price=1",
            "sort=unsupported",
        ] {
            assert!(
                CatalogQuery::parse(&Params::parse(Some(query.into()))).is_err(),
                "{query}"
            );
        }
    }
}
