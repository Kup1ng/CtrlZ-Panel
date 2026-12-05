// Whether the catalogue's data reaches a node (PR-03). Until the P6 catalogue delivery is in place, no filter list and no service's domains
// are sent to a node, so switching a filter or a service on or off saves the person's choice and changes nothing on DNS. The Filters and Services
// tabs say that in one calm line (`CatalogDeliveryNotice`) while this is `false`. The P6 delivery package sets it to `true`, which removes the
// line everywhere; nothing else in the screens depends on it, and nothing in the database does.
export const CATALOG_DELIVERY_READY = false;
