//! A throwaway RSA key of 2048 bits, whose private part is gone, and its signatures over `good()`
//! (made with openssl): `ring` makes no RSA keys.

pub const KEY: &str = "\
AAAAB3NzaC1yc2EAAAADAQABAAABAQDChlTK5D9emYP3adRoZ0bpgZPnTYmJs7s6CpLv0z43cRZrM1oFolckuKmYCjKkHH9/\
AhCXRJa7ugVn+BF/V+9ddL+WhNnSqr68IgqYv3YapMAcn65qxDgreDp67SjD4eIUPxKjtHSy1vP7MF/oP4+XCZA0W8hgxPWm\
+BI9vZNFlC1MBjRBNB6Lh7KsxDVHI+/dLmqGoWo+m65/efvVi4PTJzntuNC0vnvdaQ/2xqR6Kl/8Q4/eiiB914gTqJ9leqGh\
YO/+l30knoG8gv0U0js+UJCqFSBHFdUYHulMyAqom1+AuaIzepDuTts/ICTKkSeSyO/kiCYYr6S659JH8wW/";
pub const SHA256: &str = "\
TJnB776i8MXqtNayKI4Vh65LP9/fNkgBv8kRGLltze/LIfzPAPK3MEerm9pGGfVzHETF7dXvq9hmsIG3FCnCOAH54iybNqjD\
u4fljazVQkSU2fOpBvz3tO/UNrDBeIJYBUbY8gaJmqLTjl1P1FJNYRbPQL2F6IYsAw4KpFoY7DpgWWEHUzFwLz032x0kIVXE\
d0Ku8UXc/g8hpypNv5+ac8ewZJ5odouoq8meXVbZUeCDkTVezjy3zkjk0N7068KedhdFkDuVbKaFZgD38AZhpn95uNsDIQNw\
ITO8NlWurrcIY4jAc+bek4TyJLgiiCQ7VFwE/I5ibSgVt8Kxzx940g==";
pub const SHA512: &str = "\
Sa9IdcpQ3DZlVdFwLaprqz6FLwu7HAJ+C3QCdKXs7NU2U+xo8JU7nUjsvd9/R5tGXzcFr6j0LlOxwzw3zPor71iu8TFGNJ5G\
uQQSzFeYPFxUJs8csT/4vrmMDpLenAvxdQ/RbjBXCyOgLluwEl1gODM6w6MJtlJGZWexHeK9o13tDVlzw9vGIK2j/GcyDEvp\
L37KNnJRaypC0kVUuGTsCIdhwL7txv23vsUNYUCVhIaVcnyiCfKX88MPJJB7hICLhsdd/V8iFdm7kMa9BR/65drgVJU9FuRg\
/qvwya3Eqyui/KgwxR9WeaTzDLWLIgm6Ga9en5pboOL3bMIHZ0R9IQ==";
