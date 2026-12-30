//! Differential checks on the real review window, with no setup hook,
//! sockets or ambient credentials. Compare only the named field. A new
//! button, moving scrollbar or different revision cannot count as evidence.

use super::Window;
use rune::{
    Env, Runtime,
    render::cpu_boot::{CpuPainter, Scene, Target},
};

#[derive(Clone, Copy)]
pub(crate) struct Viewport(pub u32, pub u32, pub u32);

impl Viewport {
    pub(crate) fn runtime(self, window: Window) -> Runtime<Window> {
        let Self(w, h, scale) = self;
        let mut rt = Runtime::new(
            window,
            crate::view,
            (w as f32, h as f32),
            Env {
                system_dark: true,
                scale: scale as f32,
            },
        );
        rt.frame(0.);
        rt.settle_all();
        rt.frame(0.);
        rt
    }

    // Advance Rune's virtual clock past the review delay without a
    // wall-clock sleep. Use the production arming transition.
    pub(super) fn arm(self, rt: &mut Runtime<Window>) {
        rt.poll = Some(|w, _, tx| w.jobs.arm_review(tx));
        for _ in 0..10 {
            rt.frame(0.1);
        }
        rt.settle_all();
        rt.frame(0.);
    }

    pub(super) fn paint(self, rt: &mut Runtime<Window>) -> Vec<u8> {
        let Self(width, height, scale) = self;
        let (w, h) = (width * scale, height * scale);
        let mut painter = CpuPainter::new(1);
        let mut pixels = vec![0; usize::try_from(w * h * 4).unwrap()];
        painter.fill_masks(&mut rt.text.atlas);
        let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (w, h), [0.; 4])
            .srgb_blend(true)
            .spatial_nodes(rt.spatial_nodes());
        painter
            .paint(&scene, &mut Target::new(&mut pixels, w, h))
            .unwrap();
        pixels
    }

    // A release must not act on a replacement button, even if it has
    // returned to the same pixel. Exercise Rune's actual press tracking.
    pub(crate) fn held_resize(
        self,
        rt: &mut Runtime<Window>,
        key: &str,
        during: impl FnOnce(&mut Runtime<Window>),
    ) {
        let (x, y) = rt.find(key).unwrap();
        assert!(x > 0. && x < self.0 as f32 && y > 0. && y < self.1 as f32);
        rt.pointer_down(x, y);
        rt.frame(0.);
        rt.set_viewport((144., self.1 as f32), self.2 as f32);
        rt.frame(0.);
        during(rt);
        rt.set_viewport((self.0 as f32, self.1 as f32), self.2 as f32);
        rt.frame(0.);
        rt.pointer_up(x, y);
        rt.frame(0.);
    }

    #[track_caller]
    pub(super) fn field(self, window: Window, action: &str, name: &str) -> Vec<u8> {
        assert!(window.active && !window.tools.modal());
        let mut rt = self.runtime(window);
        // A maximum-sized command spans many screens. Exercise the last
        // visible lines at the actual approval, including scroll clipping.
        let scrolled = rt.state.jobs.previewing();
        if scrolled {
            self.arm(&mut rt);
            rt.update(|w, tx| {
                tx.scroll_to_bottom_instant(format!("review-{}", w.jobs.review.revision()))
            });
            rt.frame(0.);
            rt.settle_all();
            rt.frame(0.);
        }
        let elements = rt.elements();
        let button = elements
            .iter()
            .find(|e| e.role == "button" && e.label.as_deref() == Some(action))
            .unwrap_or_else(|| panic!("missing action {action}"));
        let mut fields = elements
            .iter()
            .filter(|e| e.test_id.as_deref() == Some(name));
        let field = fields
            .next()
            .unwrap_or_else(|| panic!("missing field {name}"));
        assert!(fields.next().is_none(), "ambiguous field {name}");
        let Self(width, height, scale) = self;
        let mut region = field.rect;
        if scrolled && region[1] < super::BAR {
            region[3] -= super::BAR - region[1];
            region[1] = super::BAR;
        }
        for (e, [x, y, w, h]) in [(field, region), (button, button.rect)] {
            assert!(
                x >= 0.
                    && y >= 0.
                    && w > 0.
                    && h > 0.
                    && x + w <= width as f32
                    && y + h <= height as f32
                    && e.opacity > 0.
                    && !e.exiting
                    && !e.disabled
                    && !e.text_cut,
                "{name} / {action} clipped at {:?}",
                e.rect
            );
        }
        let pixels = self.paint(&mut rt);
        // Reviews use neutral grays. Compare one color channel and require
        // visible contrast on the button as well as on the selected value.
        let crop = |[x, y, w, h]: [f32; 4]| {
            let px = |v: f32| (v * scale as f32).round() as usize;
            let mut ink = Vec::new();
            let stride = (width * scale) as usize * 4;
            for row in pixels.chunks_exact(stride).take(px(y + h)).skip(px(y)) {
                ink.extend(row[4 * px(x)..4 * px(x + w)].iter().step_by(4));
            }
            assert!(
                ink.iter().any(|&v| v > 128) && ink.iter().any(|&v| v < 96),
                "blank field or button {name} / {action}"
            );
            ink
        };
        crop(button.rect);
        let mut ink = crop(region);
        // Extra blank lines alone do not count.
        while ink.last() == Some(&0) {
            ink.pop();
        }
        ink
    }
}
