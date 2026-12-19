def fields(p; s): (s.properties // {} | keys[] | p + "." + .);
.properties as $r
| fields("metadata"; $r.metadata),
  fields("spec"; $r.spec),
  fields("spec.securityContext"; $r.spec.properties.securityContext),
  fields("spec.containers"; $r.spec.properties.containers.items),
  fields("spec.containers.securityContext"; $r.spec.properties.containers.items.properties.securityContext),
  fields("spec.containers.volumeMounts"; $r.spec.properties.containers.items.properties.volumeMounts.items),
  fields("spec.volumes"; $r.spec.properties.volumes.items)
